package cc.aiwfg.zerovault.storage

import cc.aiwfg.zerovault.model.CipherEnvelope
import cc.aiwfg.zerovault.model.EncryptedRecord
import cc.aiwfg.zerovault.model.KdfParams
import cc.aiwfg.zerovault.model.RecordScope
import cc.aiwfg.zerovault.model.SyncPushChange
import kotlinx.serialization.Serializable

/**
 * 本地持久化的非敏感账户元信息：
 * 绝不保存明文主密码或明文 `VaultKey`，仅保存 KDF 参数、服务端地址与密文封装信封。
 */
@Serializable
data class AccountMeta(
    val userId: String,
    val email: String,
    val serverUrl: String,
    val allowInsecureHttp: Boolean = false,
    val deviceId: String,
    val kdf: KdfParams,
    val kdfSalt: String,
    val masterWrappedVaultKey: CipherEnvelope,
    val lastSyncedRevision: Long = 0L,
    val reauthenticationRequired: Boolean = false
)

/** 本地保留的乐观并发冲突条目（仅存密文，展示时按需在内存解密） */
@Serializable
data class StoredConflict(
    val id: String,
    val recordScope: RecordScope,
    val localEnvelope: CipherEnvelope,
    val serverRecord: EncryptedRecord,
    val createdAt: String,
    val localDeleted: Boolean = false
)

/**
 * 离线优先加密缓存存储抽象接口。
 * 生产环境由 [VaultDatabaseHelper]（SQLite）实现，单元测试使用 [InMemoryVaultStorage]。
 */
interface VaultStorage {
    fun <T> atomic(action: () -> T): T = action()

    fun loadAccountMeta(): AccountMeta?
    fun saveAccountMeta(meta: AccountMeta)
    fun updateLastSyncedRevision(revision: Long)

    fun upsertEncryptedRecords(records: List<EncryptedRecord>)
    fun loadEncryptedRecords(scope: RecordScope? = null): List<EncryptedRecord>
    fun getEncryptedRecord(id: String): EncryptedRecord?

    fun enqueuePendingChange(change: SyncPushChange)
    fun loadPendingChanges(): List<SyncPushChange>
    fun getPendingChange(id: String): SyncPushChange?
    fun removePendingChanges(ids: Collection<String>)

    fun saveConflict(conflict: StoredConflict)
    fun loadConflicts(): List<StoredConflict>
    fun hasConflict(id: String): Boolean
    fun deleteConflict(id: String)

    /** 账号切换或退出登录时彻底清空全部本地密文缓存与队列 */
    fun clearAll()
}

/** 纯内存实现，专供 JVM 单元测试验证 SyncEngine 游标分页、冲突与离线队列语义 */
class InMemoryVaultStorage : VaultStorage {
    private var accountMeta: AccountMeta? = null
    private val records = linkedMapOf<String, EncryptedRecord>()
    private val pending = linkedMapOf<String, SyncPushChange>()
    private val conflicts = linkedMapOf<String, StoredConflict>()

    override fun loadAccountMeta(): AccountMeta? = accountMeta

    override fun saveAccountMeta(meta: AccountMeta) {
        accountMeta = meta
    }

    override fun updateLastSyncedRevision(revision: Long) {
        accountMeta = accountMeta?.copy(lastSyncedRevision = revision)
    }

    override fun upsertEncryptedRecords(records: List<EncryptedRecord>) {
        for (rec in records) {
            this.records[rec.id] = rec
        }
    }

    override fun loadEncryptedRecords(scope: RecordScope?): List<EncryptedRecord> =
        records.values.filter { scope == null || it.recordScope == scope }

    override fun getEncryptedRecord(id: String): EncryptedRecord? = records[id]

    override fun enqueuePendingChange(change: SyncPushChange) {
        pending[change.id] = change
    }

    override fun loadPendingChanges(): List<SyncPushChange> = pending.values.toList()
    override fun getPendingChange(id: String): SyncPushChange? = pending[id]

    override fun removePendingChanges(ids: Collection<String>) {
        for (id in ids) pending.remove(id)
    }

    override fun saveConflict(conflict: StoredConflict) {
        conflicts[conflict.id] = conflict
    }

    override fun loadConflicts(): List<StoredConflict> = conflicts.values.toList()
    override fun hasConflict(id: String): Boolean = id in conflicts

    override fun deleteConflict(id: String) {
        conflicts.remove(id)
    }

    override fun clearAll() {
        accountMeta = null
        records.clear()
        pending.clear()
        conflicts.clear()
    }
}
