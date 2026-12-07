package cc.aiwfg.zerovault

import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.model.*
import cc.aiwfg.zerovault.network.*
import cc.aiwfg.zerovault.storage.*
import kotlinx.coroutines.*
import kotlinx.serialization.encodeToString
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class NetworkSyncTest {
    private val json = NativeCryptoBridge.DefaultJson
    private val envelope = CipherEnvelope(1, "xchacha20poly1305", "nonce", "fixture")
    private val time = "2026-12-07T01:00:00Z"

    private class Tokens : TokenSessionStore {
        @Volatile var active: SessionTokens? = SessionTokens("user", "device", "old", "refresh", 900, "later")
        @Volatile var logoutCode: String? = null
        override fun currentTokens() = active
        override fun saveTokens(tokens: SessionTokens) { active = tokens }
        override fun clearTokens() { active = null }
        override fun onForceLogout(reasonCode: String, message: String) { logoutCode = reasonCode }
    }

    private inline fun <reified T> MockWebServer.queue(value: T) {
        enqueue(MockResponse().setHeader("Content-Type", "application/json").setBody(json.encodeToString(value)))
    }

    @Test
    fun `WebSocket 首帧认证且 4003 停止重连`() {
        MockWebServer().use { mock ->
            val frames = LinkedBlockingQueue<String>()
            val events = LinkedBlockingQueue<VaultWsEvent>()
            mock.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
                override fun onMessage(webSocket: WebSocket, text: String) {
                    frames.offer(text)
                    webSocket.send("""{"type":"auth_ok"}""")
                    webSocket.close(4003, "session_revoked")
                }
            }))
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val ws = VaultWebSocketClient(mock.url("/").toString(), scope, { "test-access" }, { error("不得刷新") },
                { events.offer(it) }, baseReconnectDelayMs = 25)
            try {
                ws.connect()
                val request = mock.takeRequest(5, TimeUnit.SECONDS)
                assertEquals("/api/v1/vault/ws", request?.path)
                assertNull(request?.getHeader("Authorization"))
                assertEquals(json.parseToJsonElement("""{"type":"auth","access_token":"test-access"}"""),
                    json.parseToJsonElement(checkNotNull(frames.poll(5, TimeUnit.SECONDS))))
                assertEquals(VaultWsEvent.Authenticated, events.poll(5, TimeUnit.SECONDS))
                assertTrue(events.poll(5, TimeUnit.SECONDS) is VaultWsEvent.SessionRevoked)
                assertEquals(false, (events.poll(5, TimeUnit.SECONDS) as VaultWsEvent.Disconnected).willReconnect)
                assertNull(mock.takeRequest(250, TimeUnit.MILLISECONDS))
            } finally {
                ws.disconnect()
                scope.cancel()
            }
        }
    }

    @Test
    fun `增量分页与提交冲突保留两个密文版本`() = runBlocking {
        MockWebServer().use { mock ->
            val local = InMemoryVaultStorage()
            local.saveAccountMeta(AccountMeta("user", "local@example.test", mock.url("/").toString(),
                deviceId = "device", kdf = KdfParams(), kdfSalt = "salt", masterWrappedVaultKey = envelope))
            val previous = EncryptedRecord("change", RecordScope.ITEM, 2, false, time, envelope)
            val concurrent = previous.copy(id = "external", revision = 4)
            val latest = previous.copy(revision = 5, envelope = envelope.copy(ct = "server"))
            local.enqueuePendingChange(SyncPushChange(previous.id, RecordScope.ITEM, 1, false, envelope.copy(ct = "local")))
            mock.queue(SyncPullResponse(3, true, listOf(previous)))
            mock.queue(SyncPullResponse(3, false, listOf(previous.copy(id = "other", revision = 3))))
            mock.queue(SyncPushResponse(5, emptyList(), listOf(SyncConflict(previous.id, RecordScope.ITEM, 1, latest))))
            mock.queue(SyncPullResponse(5, false, listOf(concurrent, latest)))
            val api = ZeroVaultApiClient(mock.url("/").toString(), tokenStore = Tokens())
            val sync = SyncEngine(local, NativeCryptoBridge(), pageLimit = 1)
            val result = sync.sync(api)
            assertEquals(1, result.conflictCount)
            assertEquals(5L, local.loadAccountMeta()?.lastSyncedRevision)
            assertEquals(4L, local.getEncryptedRecord("external")?.revision)
            assertTrue(local.loadPendingChanges().isEmpty())
            val conflict = local.loadConflicts().single()
            assertEquals("local", conflict.localEnvelope.ct)
            assertEquals("server", conflict.serverRecord.envelope.ct)
            sync.resolveConflict(conflict, keepLocal = true)
            assertEquals(5L, local.loadPendingChanges().single().expectedRevision)
            assertEquals(listOf("/api/v1/vault/sync?since_revision=0&limit=1",
                "/api/v1/vault/sync?since_revision=2&limit=1", "/api/v1/vault/sync",
                "/api/v1/vault/sync?since_revision=3&limit=1"), List(4) { mock.takeRequest().path })
        }
    }

    @Test
    fun `刷新单飞并在检测重放时清理会话`() = runBlocking {
        MockWebServer().use { mock ->
            val tokens = Tokens()
            val api = ZeroVaultApiClient(mock.url("/").toString(), tokenStore = tokens)
            mock.queue(AuthSessionResponse("user", "device", "new", 900, "fresh", "later"))
            val outputs = (1..6).map { async { api.refreshSingleFlight("old").accessToken } }.awaitAll()
            assertEquals(List(6) { "new" }, outputs)
            assertEquals(1, mock.requestCount)
            mock.enqueue(MockResponse().setResponseCode(401)
                .setBody("""{"error":{"code":"REFRESH_TOKEN_REUSED","message":"会话失效"}}"""))
            try {
                api.refreshSingleFlight("new")
                fail("重放应终止会话")
            } catch (error: ZeroVaultException) {
                assertEquals("REFRESH_TOKEN_REUSED", error.code)
            }
            assertEquals("REFRESH_TOKEN_REUSED", tokens.logoutCode)
            assertNull(tokens.active)
        }
    }

    @Test
    fun `默认禁止非回环 HTTP 和带查询参数的地址`() {
        assertEquals("http://127.0.0.1:8080", ServerUrlValidator.normalizeAndValidate("http://127.0.0.1:8080/"))
        listOf("http://127.example.test", "https://example.test/?token=secret", "https://example.test?").forEach {
            assertThrows(ZeroVaultException::class.java) { ServerUrlValidator.normalizeAndValidate(it) }
        }
    }
}
