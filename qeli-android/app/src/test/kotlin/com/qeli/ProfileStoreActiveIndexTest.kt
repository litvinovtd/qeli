package com.qeli

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ProfileStoreActiveIndexTest {
    @Test fun absentIndexKeepsLegacyFirstProfile() {
        assertEquals(0, ProfileStore.readActiveProfileIndex(JSONObject("{}"), 2))
    }

    @Test fun integralIndexSelectsRequestedProfile() {
        for (value in listOf("1", "1.0", "1e0")) {
            assertEquals(1, ProfileStore.readActiveProfileIndex(JSONObject("""{"active":$value}"""), 2))
        }
    }

    @Test fun malformedIndexCannotSilentlySelectFirstProfile() {
        for (value in listOf("null", "true", "\"1\"", "1.5", "2147483648", "-1", "2")) {
            assertThrows("active=$value", IllegalArgumentException::class.java) {
                ProfileStore.readActiveProfileIndex(JSONObject("""{"active":$value}"""), 2)
            }
        }
    }

    @Test fun profileCountMustBeBounded() {
        assertThrows(IllegalArgumentException::class.java) {
            ProfileStore.readActiveProfileIndex(JSONObject("{}"), 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ProfileStore.readActiveProfileIndex(JSONObject("{}"), ProfileStore.MAX_PROFILES + 1)
        }
    }

    @Test fun iosUuidSurvivesRestoreEditAndExportWithoutAliasingOtherRows() {
        val id = java.util.UUID.randomUUID()
        val entry = JSONObject().put("id", id.toString().uppercase())
        val seen = mutableSetOf<java.util.UUID>()
        val restored = ProfileStore.portableId(entry, seen)
        assertEquals(id, restored)
        val edited = ProfileStore.portableEntry("edited", "updated", restored)
        assertEquals(id, ProfileStore.portableId(edited, mutableSetOf()))
        assertEquals("updated", edited.getString("cfg"))
        assertEquals(null, ProfileStore.portableId(edited, seen))
    }

    @Test fun legacyAndInvalidIdsDoNotChangePortableSelection() {
        for (row in listOf(JSONObject(), JSONObject().put("id", "1-2-3-4-5"), JSONObject().put("id", 1))) {
            val id = ProfileStore.portableId(row, mutableSetOf())
            assertEquals(null, id)
            assertEquals(false, ProfileStore.portableEntry("legacy", "config", id).has("id"))
        }
    }
}
