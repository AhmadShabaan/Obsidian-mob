package edu.mad.obsidian_audit

import java.nio.ByteBuffer

/**
 * Minimal IPv4 / TCP / UDP packet parsing and building for the no-root capture
 * engine. The VpnService reads IPv4 packets off the TUN; these helpers read the
 * headers so the forwarder can route a flow, and build the reply packets that go
 * back into the TUN so apps see their responses. Authorized testing only.
 *
 * IPv4 only by design: the TUN routes 0.0.0.0/0 but not ::/0, so IPv6 traffic
 * bypasses the tunnel and keeps working while IPv4 is captured and forwarded.
 */
object PacketUtils {
    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    fun version(p: ByteArray): Int = if (p.isEmpty()) 0 else (p[0].toInt() ushr 4) and 0x0f
    fun ihl(p: ByteArray): Int = (p[0].toInt() and 0x0f) * 4
    fun protocol(p: ByteArray): Int = p[9].toInt() and 0xff
    fun totalLength(p: ByteArray): Int = u16(p, 2)

    fun srcAddr(p: ByteArray): ByteArray = p.copyOfRange(12, 16)
    fun dstAddr(p: ByteArray): ByteArray = p.copyOfRange(16, 20)

    fun ipToString(a: ByteArray): String =
        "${a[0].toInt() and 0xff}.${a[1].toInt() and 0xff}.${a[2].toInt() and 0xff}.${a[3].toInt() and 0xff}"

    fun u16(p: ByteArray, i: Int): Int = ((p[i].toInt() and 0xff) shl 8) or (p[i + 1].toInt() and 0xff)
    fun u32(p: ByteArray, i: Int): Long =
        ((p[i].toLong() and 0xff) shl 24) or ((p[i + 1].toLong() and 0xff) shl 16) or
            ((p[i + 2].toLong() and 0xff) shl 8) or (p[i + 3].toLong() and 0xff)

    // ---- transport header offsets (relative to start of IP packet) ----
    fun l4Offset(p: ByteArray): Int = ihl(p)
    fun srcPort(p: ByteArray): Int = u16(p, l4Offset(p))
    fun dstPort(p: ByteArray): Int = u16(p, l4Offset(p) + 2)

    // ---- TCP accessors ----
    fun tcpSeq(p: ByteArray): Long = u32(p, l4Offset(p) + 4)
    fun tcpAck(p: ByteArray): Long = u32(p, l4Offset(p) + 8)
    fun tcpDataOffset(p: ByteArray): Int = ((p[l4Offset(p) + 12].toInt() and 0xf0) ushr 4) * 4
    fun tcpFlags(p: ByteArray): Int = p[l4Offset(p) + 13].toInt() and 0xff
    fun tcpPayloadOffset(p: ByteArray): Int = l4Offset(p) + tcpDataOffset(p)
    fun tcpPayloadLength(p: ByteArray): Int = totalLength(p) - tcpPayloadOffset(p)

    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10

    // ---- UDP accessors ----
    fun udpPayloadOffset(p: ByteArray): Int = l4Offset(p) + 8
    fun udpLength(p: ByteArray): Int = u16(p, l4Offset(p) + 4)
    fun udpPayloadLength(p: ByteArray): Int = (udpLength(p) - 8).coerceAtLeast(0)

    // ---- checksums ----
    /** Standard 16-bit one's-complement checksum over [buf] from [off] for [len] bytes. */
    private fun checksum(buf: ByteArray, off: Int, len: Int, initial: Long = 0): Int {
        var sum = initial
        var i = off
        var remaining = len
        while (remaining > 1) {
            sum += (((buf[i].toInt() and 0xff) shl 8) or (buf[i + 1].toInt() and 0xff)).toLong()
            i += 2
            remaining -= 2
        }
        if (remaining > 0) sum += ((buf[i].toInt() and 0xff) shl 8).toLong()
        while ((sum shr 16) != 0L) sum = (sum and 0xffff) + (sum shr 16)
        return (sum.inv() and 0xffff).toInt()
    }

    // ---- packet builders ----

    /**
     * Build a complete IPv4 packet for the given transport [proto], with [payload]
     * as the already-built transport segment (its checksum computed separately).
     */
    private fun buildIp(src: ByteArray, dst: ByteArray, proto: Int, payload: ByteArray): ByteArray {
        val total = 20 + payload.size
        val pkt = ByteArray(total)
        pkt[0] = 0x45
        pkt[1] = 0
        pkt[2] = ((total ushr 8) and 0xff).toByte()
        pkt[3] = (total and 0xff).toByte()
        // id 0, flags = DF
        pkt[6] = 0x40
        pkt[8] = 64 // ttl
        pkt[9] = proto.toByte()
        System.arraycopy(src, 0, pkt, 12, 4)
        System.arraycopy(dst, 0, pkt, 16, 4)
        val cs = checksum(pkt, 0, 20)
        pkt[10] = ((cs ushr 8) and 0xff).toByte()
        pkt[11] = (cs and 0xff).toByte()
        System.arraycopy(payload, 0, pkt, 20, payload.size)
        return pkt
    }

    private fun pseudoHeaderSum(src: ByteArray, dst: ByteArray, proto: Int, l4Len: Int): Long {
        var sum = 0L
        sum += ((src[0].toInt() and 0xff) shl 8 or (src[1].toInt() and 0xff)).toLong()
        sum += ((src[2].toInt() and 0xff) shl 8 or (src[3].toInt() and 0xff)).toLong()
        sum += ((dst[0].toInt() and 0xff) shl 8 or (dst[1].toInt() and 0xff)).toLong()
        sum += ((dst[2].toInt() and 0xff) shl 8 or (dst[3].toInt() and 0xff)).toLong()
        sum += proto.toLong()
        sum += l4Len.toLong()
        return sum
    }

    /** Build a UDP-over-IPv4 packet from [src]:[srcPort] to [dst]:[dstPort]. */
    fun buildUdp(src: ByteArray, srcPort: Int, dst: ByteArray, dstPort: Int, data: ByteArray): ByteArray {
        val udpLen = 8 + data.size
        val seg = ByteArray(udpLen)
        seg[0] = ((srcPort ushr 8) and 0xff).toByte()
        seg[1] = (srcPort and 0xff).toByte()
        seg[2] = ((dstPort ushr 8) and 0xff).toByte()
        seg[3] = (dstPort and 0xff).toByte()
        seg[4] = ((udpLen ushr 8) and 0xff).toByte()
        seg[5] = (udpLen and 0xff).toByte()
        System.arraycopy(data, 0, seg, 8, data.size)
        val cs = checksum(seg, 0, udpLen, pseudoHeaderSum(src, dst, PROTO_UDP, udpLen))
        val cks = if (cs == 0) 0xffff else cs
        seg[6] = ((cks ushr 8) and 0xff).toByte()
        seg[7] = (cks and 0xff).toByte()
        return buildIp(src, dst, PROTO_UDP, seg)
    }

    /** Build a TCP-over-IPv4 segment with the given fields and optional [data]. */
    fun buildTcp(
        src: ByteArray, srcPort: Int, dst: ByteArray, dstPort: Int,
        seq: Long, ack: Long, flags: Int, window: Int, data: ByteArray = ByteArray(0),
    ): ByteArray {
        val tcpLen = 20 + data.size
        val seg = ByteArray(tcpLen)
        seg[0] = ((srcPort ushr 8) and 0xff).toByte()
        seg[1] = (srcPort and 0xff).toByte()
        seg[2] = ((dstPort ushr 8) and 0xff).toByte()
        seg[3] = (dstPort and 0xff).toByte()
        ByteBuffer.wrap(seg, 4, 4).putInt((seq and 0xffffffffL).toInt())
        ByteBuffer.wrap(seg, 8, 4).putInt((ack and 0xffffffffL).toInt())
        seg[12] = 0x50 // data offset 5 words, no options
        seg[13] = flags.toByte()
        seg[14] = ((window ushr 8) and 0xff).toByte()
        seg[15] = (window and 0xff).toByte()
        if (data.isNotEmpty()) System.arraycopy(data, 0, seg, 20, data.size)
        val cs = checksum(seg, 0, tcpLen, pseudoHeaderSum(src, dst, PROTO_TCP, tcpLen))
        seg[16] = ((cs ushr 8) and 0xff).toByte()
        seg[17] = (cs and 0xff).toByte()
        return buildIp(src, dst, PROTO_TCP, seg)
    }
}
