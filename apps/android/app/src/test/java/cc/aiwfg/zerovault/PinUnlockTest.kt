package cc.aiwfg.zerovault

import cc.aiwfg.zerovault.crypto.NativeCryptoBridge
import cc.aiwfg.zerovault.security.*
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class PinUnlockTest {
    private class SavedState : PinStateStore {
        private var data: String? = null
        override fun load(): PersistedPinState? = data?.let { NativeCryptoBridge.DefaultJson.decodeFromString(it) }
        override fun save(state: PersistedPinState) {
            data = NativeCryptoBridge.DefaultJson.encodeToString(PersistedPinState.serializer(), state)
        }
        override fun clear() { data = null }
    }

    @Test
    fun `五次失败在重建管理器后仍生效并清除封装`() {
        val user = "b317d3be-75fd-4ca8-b625-aad627f20cf9"
        val device = "c885293d-750b-4df4-a279-21262130eac5"
        val crypto = NativeCryptoBridge()
        val state = SavedState()
        val vault = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 42 })
        PinUnlockManager(crypto, state).enablePin(user, device, vault, "963710", "963710")
        assertEquals(PinUnlockOutcome.WrongPin(4), PinUnlockManager(crypto, state).unlockWithPin(user, device, "000000"))
        assertEquals(PinUnlockOutcome.Success(vault), PinUnlockManager(crypto, state).unlockWithPin(user, device, "963710"))
        assertEquals(5, PinUnlockManager(crypto, state).remainingAttempts(user, device))
        for (remaining in 4 downTo 1) {
            val restarted = PinUnlockManager(crypto, state)
            assertEquals(PinUnlockOutcome.WrongPin(remaining), restarted.unlockWithPin(user, device, "000000"))
        }
        assertEquals(PinUnlockOutcome.LockedOutAndWiped, PinUnlockManager(crypto, state).unlockWithPin(user, device, "000000"))
        assertNull(state.load())
        assertEquals(PinUnlockOutcome.NotConfigured, PinUnlockManager(crypto, state).unlockWithPin(user, device, "963710"))
    }
}
