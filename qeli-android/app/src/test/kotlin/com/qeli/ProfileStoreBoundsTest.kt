package com.qeli

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProfileStoreBoundsTest {
    private val limits = ProfileStore.SizeLimits()
    @Test fun plaintextAndEnvelopeAcceptExactMaximum() {
        assertEquals(8 * 1024 * 1024, limits.maxPlaintext)
        assertEquals(limits.maxPlaintext + 29, limits.maxEnvelope)
        assertEquals(((limits.maxEnvelope + 2) / 3) * 4, limits.maxEncoded)
        limits.requirePlaintext(limits.maxPlaintext)
        limits.requireEnvelope(limits.maxEnvelope)
        limits.requireEncoded(limits.maxEncoded)
    }

    @Test fun eachLayerRejectsOversizedInputBeforeFurtherAllocation() {
        assertThrows(IllegalArgumentException::class.java) {
            limits.requirePlaintext(limits.maxPlaintext + 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            limits.requireEnvelope(limits.maxEnvelope + 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            limits.requireEncoded(limits.maxEncoded + 1)
        }
    }
}
