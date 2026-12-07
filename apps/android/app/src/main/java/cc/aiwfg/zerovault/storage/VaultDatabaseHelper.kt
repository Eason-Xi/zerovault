package cc.aiwfg.zerovault.storage

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.CipherEnvelope
import cc.aiwfg.zerovault.model.EncryptedRecord
import cc.aiwfg.zerovault.model.RecordScope
import cc.aiwfg.zerovault.model.SyncPushChange
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Android 原生离线 SQLite 加密缓存实现（仅存密文信封与非敏感账户元信息）：
 * - 数据库位于应用私有 `MODE_PRIVATE` 沙盒目录，且 `AndroidManifest` 已关闭 `allowBackup`
 * - 绝不落盘任何明文密码库字段、明文主密码或明文 `VaultKey`
 */
class VaultDatabaseHelper(
    context: Context,
    private val json: Json = NativeCryptoBridge.DefaultJson
) : SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION), VaultStorage {
    override fun <T> atomic(action: () -> T): T {
        val db = writableDatabase
        db.beginTransaction()
        try {
            val result = action()
            db.setTransactionSuccessful()
            return result
        } finally {
            db.endTransaction()
        }
    }

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.enableWriteAheadLogging()
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE account_meta (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                meta_json TEXT NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE encrypted_records (
                id TEXT PRIMARY KEY,
                record_scope TEXT NOT NULL,
                revision INTEGER NOT NULL,
                deleted INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                envelope_json TEXT NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            "CREATE INDEX idx_encrypted_records_scope ON encrypted_records(record_scope)"
        )
        db.execSQL(
            """
            CREATE TABLE pending_changes (
                id TEXT PRIMARY KEY,
                record_scope TEXT NOT NULL,
                expected_revision INTEGER NOT NULL,
                deleted INTEGER NOT NULL,
                envelope_json TEXT NOT NULL,
                queued_at INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE sync_conflicts (
                id TEXT PRIMARY KEY,
                conflict_json TEXT NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // v1 初始版本，后续升级采用显式迁移
    }

    override fun loadAccountMeta(): AccountMeta? {
        readableDatabase.rawQuery(
            "SELECT meta_json FROM account_meta WHERE singleton_id = 1",
            null
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return json.decodeFromString<AccountMeta>(cursor.getString(0))
        }
    }

    override fun saveAccountMeta(meta: AccountMeta) {
        val values = ContentValues().apply {
            put("singleton_id", 1)
            put("meta_json", json.encodeToString(meta))
        }
        writableDatabase.insertWithOnConflict(
            "account_meta",
            null,
            values,
            SQLiteDatabase.CONFLICT_REPLACE
        )
    }

    override fun updateLastSyncedRevision(revision: Long) {
        val current = loadAccountMeta() ?: return
        saveAccountMeta(current.copy(lastSyncedRevision = revision))
    }

    override fun upsertEncryptedRecords(records: List<EncryptedRecord>) {
        if (records.isEmpty()) return
        val db = writableDatabase
        db.beginTransaction()
        try {
            for (rec in records) {
                val values = ContentValues().apply {
                    put("id", rec.id)
                    put("record_scope", rec.recordScope.toDbString())
                    put("revision", rec.revision)
                    put("deleted", if (rec.deleted) 1 else 0)
                    put("updated_at", rec.updatedAt)
                    put("envelope_json", json.encodeToString(rec.envelope))
                }
                db.insertWithOnConflict(
                    "encrypted_records",
                    null,
                    values,
                    SQLiteDatabase.CONFLICT_REPLACE
                )
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    override fun loadEncryptedRecords(scope: RecordScope?): List<EncryptedRecord> {
        val selection = if (scope != null) "record_scope = ?" else null
        val args = if (scope != null) arrayOf(scope.toDbString()) else null
        val result = mutableListOf<EncryptedRecord>()
        readableDatabase.query(
            "encrypted_records",
            arrayOf("id", "record_scope", "revision", "deleted", "updated_at", "envelope_json"),
            selection,
            args,
            null,
            null,
            "revision ASC"
        ).use { c ->
            while (c.moveToNext()) {
                result += EncryptedRecord(
                    id = c.getString(0),
                    recordScope = c.getString(1).toRecordScope(),
                    revision = c.getLong(2),
                    deleted = c.getInt(3) != 0,
                    updatedAt = c.getString(4),
                    envelope = json.decodeFromString<CipherEnvelope>(c.getString(5))
                )
            }
        }
        return result
    }

    override fun getEncryptedRecord(id: String): EncryptedRecord? {
        readableDatabase.query(
            "encrypted_records",
            arrayOf("id", "record_scope", "revision", "deleted", "updated_at", "envelope_json"),
            "id = ?",
            arrayOf(id),
            null,
            null,
            null
        ).use { c ->
            if (!c.moveToFirst()) return null
            return EncryptedRecord(
                id = c.getString(0),
                recordScope = c.getString(1).toRecordScope(),
                revision = c.getLong(2),
                deleted = c.getInt(3) != 0,
                updatedAt = c.getString(4),
                envelope = json.decodeFromString<CipherEnvelope>(c.getString(5))
            )
        }
    }

    override fun enqueuePendingChange(change: SyncPushChange) {
        val values = ContentValues().apply {
            put("id", change.id)
            put("record_scope", change.recordScope.toDbString())
            put("expected_revision", change.expectedRevision)
            put("deleted", if (change.deleted) 1 else 0)
            put("envelope_json", json.encodeToString(change.envelope))
            put("queued_at", System.currentTimeMillis())
        }
        writableDatabase.insertWithOnConflict(
            "pending_changes",
            null,
            values,
            SQLiteDatabase.CONFLICT_REPLACE
        )
    }

    override fun loadPendingChanges(): List<SyncPushChange> = queryPendingChanges(null)

    override fun getPendingChange(id: String): SyncPushChange? = queryPendingChanges(id).singleOrNull()

    private fun queryPendingChanges(id: String?): List<SyncPushChange> {
        val result = mutableListOf<SyncPushChange>()
        readableDatabase.query(
            "pending_changes",
            arrayOf("id", "record_scope", "expected_revision", "deleted", "envelope_json"),
            if (id == null) null else "id = ?",
            id?.let { arrayOf(it) },
            null,
            null,
            "queued_at ASC"
        ).use { c ->
            while (c.moveToNext()) {
                result += SyncPushChange(
                    id = c.getString(0),
                    recordScope = c.getString(1).toRecordScope(),
                    expectedRevision = c.getLong(2),
                    deleted = c.getInt(3) != 0,
                    envelope = json.decodeFromString<CipherEnvelope>(c.getString(4))
                )
            }
        }
        return result
    }

    override fun removePendingChanges(ids: Collection<String>) {
        if (ids.isEmpty()) return
        val db = writableDatabase
        db.beginTransaction()
        try {
            for (id in ids) {
                db.delete("pending_changes", "id = ?", arrayOf(id))
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    override fun saveConflict(conflict: StoredConflict) {
        val values = ContentValues().apply {
            put("id", conflict.id)
            put("conflict_json", json.encodeToString(conflict))
        }
        writableDatabase.insertWithOnConflict(
            "sync_conflicts",
            null,
            values,
            SQLiteDatabase.CONFLICT_REPLACE
        )
    }

    override fun loadConflicts(): List<StoredConflict> {
        val result = mutableListOf<StoredConflict>()
        readableDatabase.query("sync_conflicts", arrayOf("conflict_json"), null, null, null, null, null)
            .use { c ->
                while (c.moveToNext()) {
                    result += json.decodeFromString<StoredConflict>(c.getString(0))
                }
            }
        return result
    }

    override fun deleteConflict(id: String) {
        writableDatabase.delete("sync_conflicts", "id = ?", arrayOf(id))
    }

    override fun hasConflict(id: String): Boolean =
        readableDatabase.query("sync_conflicts", arrayOf("id"), "id = ?", arrayOf(id), null, null, null)
            .use { it.moveToFirst() }

    override fun clearAll() {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.delete("account_meta", null, null)
            db.delete("encrypted_records", null, null)
            db.delete("pending_changes", null, null)
            db.delete("sync_conflicts", null, null)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    private fun RecordScope.toDbString(): String = when (this) {
        RecordScope.ITEM -> "item"
        RecordScope.FOLDER -> "folder"
    }

    private fun String.toRecordScope(): RecordScope = when (this) {
        "folder" -> RecordScope.FOLDER
        else -> RecordScope.ITEM
    }

    companion object {
        private const val DB_NAME = "zerovault_encrypted_cache.db"
        private const val DB_VERSION = 1
    }
}
