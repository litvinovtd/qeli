package com.qeli

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CarrierDiagnosticsTest {
    private fun snapshot(elapsed: Long, finished: Long, run: Long = 1): JSONObject {
        val row = JSONObject("""{
            "carrier_id":1,"logical_slot":0,"closed":false,"activity":"active",
            "accounting_supported":true,"progress_boundary":"carrier_io_acceptance",
            "accepted_packets":2,"accepted_bytes":2000,"local_finished_packets":1,
            "local_finished_bytes":0,"cancelled_packets":0,"cancelled_bytes":0,
            "rejected_packets":0,"rejected_bytes":0,"queue_full_drops_packets":0,
            "queue_full_drops_bytes":0,"queued_packets":1,"queued_bytes":1000,
            "in_flight_packets":0,"in_flight_bytes":0,"pending_packets":1,
            "pending_bytes":1000,"max_queue_wait_ms":10,"write_progress_bytes":100,
            "backlog_episode_ms":10,"oldest_in_flight_ms":null,"last_queue_wait_ms":10,
            "last_local_finish_ago_ms":10,"last_write_progress_ago_ms":5,
            "pending_no_write_progress_ms":5
        }""").put("local_finished_bytes", finished)
        return JSONObject().put("schema", 1).put("supported", true)
            .put("runtime_available", true).put("finished", false).put("scope", "tcp_uplink")
            .put("completion", "local_write_flush_not_peer_ack").put("run_id", run)
            .put("age_semantics", "queue_wait_sample_and_pending_episode")
            .put("progress_timestamps", "sampled")
            .put("payloads", "queued_tunnel_payloads_including_control")
            .put("elapsed_ms", elapsed).put("omitted_carriers", 0).put("carriers", JSONArray().put(row))
    }

    @Test
    fun `report drops free text and rejects noninteger counters`() {
        val input = snapshot(1000, 1000).put("profile", "secret configuration")
        input.getJSONArray("carriers").getJSONObject(0).put("endpoint", "private.example")
        val cleaned = CarrierDiagnostics.sanitize(input.toString())!!
        assertFalse(cleaned.contains("secret"))
        assertFalse(cleaned.contains("private.example"))
        input.getJSONArray("carriers").getJSONObject(0).put("accepted_bytes", "password=secret")
        assertNull(CarrierDiagnostics.sanitize(input.toString()))
    }

    @Test
    fun `repeated source sample does not invent rate or replay terminal events`() {
        val sampler = CarrierDiagnosticsSampler()
        sampler.sample(snapshot(1000, 1000).toString())
        assertTrue(sampler.sample(snapshot(1000, 1000).toString()).lines.isEmpty())
        val next = sampler.sample(snapshot(3000, 3000).toString())
        assertTrue(next.lines.single().contains("local_Bps=1000"))
        val closed = snapshot(4000, 3000).apply {
            put("finished", true).put("runtime_available", false)
            getJSONArray("carriers").getJSONObject(0).put("closed", true).put("activity", "closed")
        }
        assertTrue(sampler.sample(closed.toString()).lines.isNotEmpty())
        assertTrue(sampler.sample(closed.toString()).lines.isEmpty())
    }

    @Test
    fun `new generation never computes throughput from its predecessor`() {
        val sampler = CarrierDiagnosticsSampler()
        sampler.sample(snapshot(1000, 100000).toString())
        val next = sampler.sample(snapshot(2000, 1000, run = 2).toString())
        assertTrue(next.lines.single().contains("local_Bps=unavailable"))
    }

    @Test
    fun `terminal transition in the same millisecond is retained without a rate`() {
        val sampler = CarrierDiagnosticsSampler()
        sampler.sample(snapshot(1000, 1000).toString())
        val terminal = snapshot(1000, 1000).apply {
            put("finished", true).put("runtime_available", false)
            getJSONArray("carriers").getJSONObject(0).put("closed", true).put("activity", "closed")
        }
        val result = sampler.sample(terminal.toString())
        assertTrue(JSONObject(result.snapshot!!).getBoolean("finished"))
        assertTrue(result.lines.single().contains("local_Bps=unavailable"))
    }

    private fun peer(path: String, reason: String, udpBytes: Long = 100): JSONObject = JSONObject()
        .put("path", path).put("reason", reason)
        .put("vpn_address", "10.77.0.3").put("wan_address", "secret.example")
        .put("udp_tx_bytes", udpBytes).put("udp_rx_bytes", 60)
        .put("tcp_tx_bytes", 40).put("tcp_rx_bytes", 20).put("relay_admitted_bytes", 10)

    @Test
    fun `direct peer samples log transitions and export numeric totals without addresses`() {
        val sampler = CarrierDiagnosticsSampler()
        fun sample(elapsed: Long, path: String, reason: String) = sampler.sample(
            snapshot(elapsed, 1000).put("peer_direct", peer(path, reason)).toString(),
            includeCarrierLines = false,
        )
        val udp = sample(1000, "udp", "udp_verified")
        assertTrue(udp.lines.single().contains("path=udp"))
        assertFalse(udp.snapshot!!.contains("10.77.0.3"))
        assertFalse(udp.snapshot!!.contains("secret.example"))
        assertTrue(sample(2000, "udp", "udp_verified").lines.isEmpty())
        assertTrue(sample(3000, "tcp", "udp_unavailable_tcp_verified").lines.single().contains("path=tcp"))
        assertTrue(sample(4000, "server", "no_verified_direct_path").lines.single().contains("path=server"))
        val terminal = snapshot(5000, 1000).put("finished", true).put("runtime_available", false)
            .put("peer_direct", peer("shutdown", "session_closed", udpBytes = 125))
        val finished = sampler.sample(terminal.toString())
        assertTrue(finished.lines.first().contains("path=shutdown"))
        assertTrue(finished.lines.first().contains("udp_tx_bytes=125"))
        assertTrue(JSONObject(finished.snapshot!!).getJSONObject("peer_direct").getLong("udp_tx_bytes") == 125L)
    }

    @Test
    fun `automatic peer reports track each connection and omit both addresses`() {
        val sampler = CarrierDiagnosticsSampler()
        fun sample(elapsed: Long, first: JSONObject, swapped: Boolean = false): CarrierDiagnosticsSample {
            val one = first.put("peer_id", 1)
            val two = peer("udp", "udp_verified").put("peer_id", 2)
            val peers = if (swapped) JSONArray().put(two).put(one) else JSONArray().put(one).put(two)
            return sampler.sample(snapshot(elapsed, 1000).put("peer_direct_peers", peers).toString(),
                includeCarrierLines = false)
        }
        val both = sample(1000, peer("udp", "udp_verified"))
        assertTrue(both.lines.size == 2)
        assertFalse(both.snapshot!!.contains("10.77.0.3"))
        assertFalse(both.snapshot!!.contains("secret.example"))
        assertTrue(sample(2000, peer("udp", "udp_verified"), swapped = true).lines.isEmpty())
        val fallback = sample(3000, peer("tcp", "udp_unavailable_tcp_verified"), swapped = true)
        assertTrue(fallback.lines.single().contains("path=tcp"))
        assertTrue(fallback.lines.single().contains("peer_id=1"))
    }

    @Test
    fun `direct peer report preserves policy and allowlisted routing facts`() {
        val rows = JSONArray()
            .put(peer("tcp", "tcp_preferred").put("peer_id", 1)
                .put("last_routed_path", "server").put("last_direct_tx_path", "udp")
                .put("recovery_queue_full_drops", 2))
            .put(peer("tcp", "tcp_only").put("peer_id", 2)
                .put("last_routed_path", "secret.example").put("last_direct_tx_path", "server"))
        val raw = snapshot(1000, 1000).put("peer_direct_peers", rows)
        val sample = CarrierDiagnosticsSampler().sample(raw.toString(), includeCarrierLines = false)
        val peers = JSONObject(sample.snapshot!!).getJSONArray("peer_direct_peers")
        val preferred = peers.getJSONObject(0)
        assertTrue(preferred.getString("reason") == "tcp_preferred")
        assertTrue(preferred.getString("last_routed_path") == "server")
        assertTrue(preferred.getString("last_direct_tx_path") == "udp")
        assertTrue(preferred.getLong("recovery_queue_full_drops") == 2L)
        assertTrue(sample.lines.first().contains("last_routed_path=server"))
        val limited = peers.getJSONObject(1)
        assertTrue(limited.getString("reason") == "tcp_only")
        assertFalse(limited.has("last_routed_path"))
        assertFalse(limited.has("last_direct_tx_path"))
        assertFalse(limited.has("recovery_queue_full_drops"))
    }

    @Test
    fun `many peers retain their path rows and the total count`() {
        val peers = JSONArray()
        repeat(64) { peers.put(peer("udp", "udp_verified").put("peer_id", it + 1)) }
        val clean = JSONObject(CarrierDiagnostics.sanitize(snapshot(1000, 1000)
            .put("peer_direct_peers", peers).put("peer_direct_peer_count", 70).toString())!!)
        assertTrue(clean.getJSONArray("peer_direct_peers").length() == 64)
        assertTrue(clean.getLong("peer_direct_peer_count") == 70L)
        assertFalse(clean.toString().contains("10.77.0.3"))
    }

    @Test
    fun `direct peer activity reflects recent payload and resets when samples change generation`() {
        val sampler = CarrierDiagnosticsSampler()
        fun sample(elapsed: Long, udp: Long, tcp: Long, run: Long = 1, total: Long = 1) =
            sampler.sample(snapshot(elapsed, 1000, run = run)
                .put("peer_direct_peers", JSONArray().put(
                    peer("server", "no_verified_direct_path", udpBytes = udp)
                        .put("peer_id", 1).put("tcp_rx_bytes", tcp)
                )).put("peer_direct_peer_count", total).toString(), includeCarrierLines = false)
                .directPeerActivity

        assertNull(sample(1000, 0, 0))
        assertEquals(DirectPeerActivity.UDP, sample(2000, 100, 0))
        assertEquals(DirectPeerActivity.TCP, sample(3000, 100, 50))
        assertEquals(DirectPeerActivity.UDP_AND_TCP, sample(4000, 120, 80))
        assertEquals(DirectPeerActivity.NONE, sample(5000, 120, 80))
        assertNull(sample(6000, 120, 80, total = 2))
        assertNull(sample(1000, 120, 80, run = 2))
        assertNull(sampler.sample(null).directPeerActivity)
    }

    @Test
    fun `a malformed peer record does not discard the carrier snapshot`() {
        for (invalid in listOf(
            peer("udp", "no_live_grant"),
            peer("udp", "udp_verified", udpBytes = -1),
            peer("udp", "udp_verified").put("tcp_tx_bytes", "private"),
        )) {
            val clean = JSONObject(CarrierDiagnostics.sanitize(snapshot(1000, 1000)
                .put("peer_direct", invalid).toString())!!)
            assertFalse(clean.has("peer_direct"))
            assertTrue(clean.getJSONArray("carriers").length() == 1)
        }
    }

    @Test
    fun `carrier count and negative ages are bounded`() {
        val input = snapshot(1000, 1000)
        val rows = input.getJSONArray("carriers")
        repeat(32) { rows.put(JSONObject(rows.getJSONObject(0).toString()).put("carrier_id", it + 2)) }
        assertNull(CarrierDiagnostics.sanitize(input.toString()))
        val negative = snapshot(1000, 1000)
        negative.getJSONArray("carriers").getJSONObject(0).put("oldest_in_flight_ms", -1)
        assertNull(CarrierDiagnostics.sanitize(negative.toString()))
    }
}
