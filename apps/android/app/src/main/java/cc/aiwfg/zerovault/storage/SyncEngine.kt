package cc.aiwfg.zerovault.storage

import cc.aiwfg.zerovault.crypto.CryptoEngine
import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.EncryptedRecord
import cc.aiwfg.zerovault.model.Folder
import cc.aiwfg.zerovault.model.RecordScope
import cc.aiwfg.zerovault.model.SyncPushChange
import cc.aiwfg.zerovault.model.VaultItem
import cc.aiwfg.zerovault.model.ZeroVaultException
import cc.aiwfg.zerovault.network.ZeroVaultApiClient
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import java.time.Instant

data class SyncSummary(
    val pulledCount: Int,
    val pushedCount: Int,
    val conflictCount: Int,
    val latestRevision: Long
)

data class DecryptedVaultSnapshot(
    val items: List<VaultItem>,
    val folders: List<Folder>,
    val integrityErrors: Int,
    val revisions: Map<String, Long> = emptyMap()
)

/**
 * 零知识增量同步引擎：
 * - 严格遵守 `API_SPEC.md` `has_more` 游标分页规范（仅在 `has_more == false` 时将 `lastSyncedRevision` 推进至 `latestRevision`）；
 * - 推送分片（单批上限 200 条），遇到乐观并发冲突绝不静默覆盖，保存 [StoredConflict] 供用户显式决策；
 * - 解密时强制校验 `decrypted.id == record.id`，以密文内 `deleted_at` 作为权威删除态。
 */
class SyncEngine(
    private val storage: VaultStorage,
    private val crypto: CryptoEngine,
    private val json: Json = NativeCryptoBridge.DefaultJson,
    private val pageLimit: Int = 32,
    private val pushBatchSize: Int = 200
) {
    private val syncMutex = Mutex()

    suspend fun sync(apiClient: ZeroVaultApiClient): SyncSummary = syncMutex.withLock {
        val meta = storage.loadAccountMeta()
            ?: throw ZeroVaultException("NOT_LOGGED_IN", "尚未登录账户，无法同步")

        // 1. 先分页拉取服务端增量（确保 has_more 完整消费）
        var (pulledCount, finalLatestRevision) = pullPages(apiClient, meta.lastSyncedRevision)

        // 2. 分片推送离线待同步队列
        val pending = storage.loadPendingChanges()
        var pushedCount = 0
        var conflictCount = 0
        for (batch in pendingBatches(pending)) {
            val resp = apiClient.pushSync(batch)
            val pendingById = batch.associateBy { it.id }
            val replyIds = resp.accepted.map { it.id } + resp.conflicts.map { it.id }
            if (replyIds.size != batch.size || replyIds.toSet() != pendingById.keys) {
                throw ZeroVaultException("SYNC_RESPONSE_ERROR", "同步回执的记录标识无效")
            }
            val acceptedRecords = resp.accepted.map { accepted ->
                val sent = pendingById.getValue(accepted.id)
                val existing = storage.getEncryptedRecord(accepted.id)?.revision ?: 0
                check(accepted.recordScope == sent.recordScope &&
                    accepted.revision > maxOf(sent.expectedRevision, existing) &&
                    accepted.revision <= resp.newRevision) { "同步回执的修订版本无效" }
                EncryptedRecord(accepted.id, accepted.recordScope, accepted.revision, sent.deleted,
                    accepted.updatedAt, sent.envelope)
            }
            val now = Instant.now().toString()
            val conflicts = resp.conflicts.map { conflict ->
                val sent = pendingById.getValue(conflict.id)
                val remote = conflict.serverRecord
                check(conflict.recordScope == sent.recordScope && remote.recordScope == sent.recordScope &&
                    remote.id == sent.id && conflict.expectedRevision == sent.expectedRevision) {
                    "同步冲突回执的记录标识无效"
                }
                StoredConflict(sent.id, sent.recordScope, sent.envelope, remote, now, sent.deleted)
            }
            storage.atomic {
                storage.upsertEncryptedRecords(acceptedRecords)
                for (conflict in conflicts) {
                    storage.saveConflict(conflict)
                    val existing = storage.getEncryptedRecord(conflict.id)?.revision ?: 0
                    if (conflict.serverRecord.revision >= existing) {
                        storage.upsertEncryptedRecords(listOf(conflict.serverRecord))
                    }
                }
                storage.removePendingChanges(replyIds)
            }
            pushedCount += acceptedRecords.size
            conflictCount += conflicts.size
        }

        // 推送成功推进了服务端 revision 时，再快速补拉一次确保本地 lastSyncedRevision 精准对齐
        if (pushedCount > 0 || conflictCount > 0) {
            val (additional, latest) = pullPages(apiClient, finalLatestRevision)
            pulledCount += additional
            finalLatestRevision = latest
        }

        SyncSummary(
            pulledCount = pulledCount,
            pushedCount = pushedCount,
            conflictCount = conflictCount,
            latestRevision = finalLatestRevision
        )
    }

    private suspend fun pullPages(api: ZeroVaultApiClient, start: Long): Pair<Int, Long> {
        var cursor = start
        var count = 0
        while (true) {
            val page = api.pullSync(cursor, pageLimit)
            val revisions = page.records.map { it.revision }
            val last = revisions.lastOrNull() ?: cursor
            if (page.latestRevision < last || revisions.any { it <= cursor } ||
                revisions.zipWithNext().any { (left, right) -> left >= right } ||
                (page.hasMore && last == cursor)
            ) throw ZeroVaultException("SYNC_CURSOR_ERROR", "服务端同步游标无效")
            count += page.records.size
            storage.atomic {
                storage.upsertEncryptedRecords(page.records.filter { record ->
                    record.revision >= (storage.getEncryptedRecord(record.id)?.revision ?: 0L)
                })
                if (!page.hasMore) storage.updateLastSyncedRevision(page.latestRevision)
            }
            if (!page.hasMore) return count to page.latestRevision
            cursor = last
        }
    }

    private fun pendingBatches(changes: List<SyncPushChange>): Sequence<List<SyncPushChange>> = sequence {
        val batch = mutableListOf<SyncPushChange>()
        var size = 0
        for (change in changes) {
            val estimate = change.envelope.ct.length + 512
            require(estimate <= 2 * 1024 * 1024) { "同步记录超出大小限制" }
            if (batch.size >= pushBatchSize || size + estimate > 2 * 1024 * 1024) {
                yield(batch.toList())
                batch.clear()
                size = 0
            }
            batch += change
            size += estimate
        }
        if (batch.isNotEmpty()) yield(batch)
    }

    fun resolveConflict(conflict: StoredConflict, keepLocal: Boolean) = storage.atomic {
        if (keepLocal) {
            storage.enqueuePendingChange(SyncPushChange(conflict.id, conflict.recordScope,
                conflict.serverRecord.revision, conflict.localDeleted, conflict.localEnvelope))
        }
        storage.deleteConflict(conflict.id)
    }

    /** 离线保存/更新条目：先使用 Rust 加密并绑定 AAD，再写入本地密文表并入队待同步变更 */
    fun saveItemLocally(vaultKeyB64: String, userId: String, item: VaultItem, baseRevision: Long? = null) {
        check(!storage.hasConflict(item.id)) { "请先解决该条目的同步冲突" }
        val expectedRev = baseRevision ?: expectedRevision(item.id)
        val envelope = crypto.encryptRecord(
            vaultKeyB64 = vaultKeyB64,
            userId = userId,
            recordId = item.id,
            scope = RecordScope.ITEM,
            data = json.encodeToJsonElement(item)
        )
        val deleted = item.deletedAt != null
        storage.enqueuePendingChange(
            SyncPushChange(
                id = item.id,
                recordScope = RecordScope.ITEM,
                expectedRevision = expectedRev,
                deleted = deleted,
                envelope = envelope
            )
        )
    }

    /** 离线保存/更新文件夹 */
    fun saveFolderLocally(vaultKeyB64: String, userId: String, folder: Folder) {
        check(!storage.hasConflict(folder.id)) { "请先解决该文件夹的同步冲突" }
        val expectedRev = expectedRevision(folder.id)
        val envelope = crypto.encryptRecord(
            vaultKeyB64 = vaultKeyB64,
            userId = userId,
            recordId = folder.id,
            scope = RecordScope.FOLDER,
            data = json.encodeToJsonElement(folder)
        )
        val deleted = folder.deletedAt != null
        storage.enqueuePendingChange(
            SyncPushChange(
                id = folder.id,
                recordScope = RecordScope.FOLDER,
                expectedRevision = expectedRev,
                deleted = deleted,
                envelope = envelope
            )
        )
    }

    private fun expectedRevision(id: String): Long =
        storage.getPendingChange(id)?.expectedRevision
            ?: storage.getEncryptedRecord(id)?.revision ?: 0L

    /** 解密本地缓存全部条目与文件夹，严格校验 `decrypted.id == record.id` */
    fun decryptLocalVault(vaultKeyB64: String, userId: String): DecryptedVaultSnapshot {
        val items = mutableListOf<VaultItem>()
        val folders = mutableListOf<Folder>()
        var integrityErrors = 0

        val records = storage.loadEncryptedRecords().associateBy { it.id }.toMutableMap()
        for (change in storage.loadPendingChanges()) {
            records[change.id] = EncryptedRecord(change.id, change.recordScope, change.expectedRevision,
                change.deleted, "", change.envelope)
        }
        for (rec in records.values) {
            try {
                val decryptedEl = crypto.decryptRecord(
                    vaultKeyB64 = vaultKeyB64,
                    userId = userId,
                    recordId = rec.id,
                    scope = rec.recordScope,
                    envelope = rec.envelope
                )
                when (rec.recordScope) {
                    RecordScope.ITEM -> {
                        val item = json.decodeFromJsonElement<VaultItem>(decryptedEl)
                        if (item.id != rec.id) {
                            integrityErrors += 1
                        } else {
                            items += item
                        }
                    }
                    RecordScope.FOLDER -> {
                        val folder = json.decodeFromJsonElement<Folder>(decryptedEl)
                        if (folder.id != rec.id) {
                            integrityErrors += 1
                        } else {
                            folders += folder
                        }
                    }
                }
            } catch (_: Exception) {
                integrityErrors += 1
            }
        }
        return DecryptedVaultSnapshot(
            items = items.sortedByDescending { it.updatedAt },
            folders = folders.sortedBy { it.name.lowercase() },
            integrityErrors = integrityErrors,
            revisions = records.mapValues { it.value.revision }
        )
    }
}
