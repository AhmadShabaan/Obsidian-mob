package edu.mad.obsidian_audit

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Forwards captured IPv4/UDP datagrams through protected sockets so they reach
 * the real destination while the VPN is up, and writes the replies back into the
 * TUN. One [DatagramSocket] per (clientPort, dstIp, dstPort) flow, each with a
 * reader thread. Handles DNS and any other UDP. Authorized testing only.
 */
class UdpForwarder(private val gw: TunGateway) {
    private val flows = ConcurrentHashMap<String, Flow>()

    fun handle(packet: ByteArray) {
        val src = PacketUtils.srcAddr(packet)
        val dst = PacketUtils.dstAddr(packet)
        val sPort = PacketUtils.srcPort(packet)
        val dPort = PacketUtils.dstPort(packet)
        val payOff = PacketUtils.udpPayloadOffset(packet)
        val payLen = PacketUtils.udpPayloadLength(packet)
        if (payOff + payLen > packet.size) return
        val data = packet.copyOfRange(payOff, payOff + payLen)
        val key = "$sPort>${PacketUtils.ipToString(dst)}:$dPort"
        val flow = flows.getOrPut(key) { Flow(src, sPort, dst, dPort, key) }
        flow.send(data)
    }

    fun shutdown() {
        for (f in flows.values) f.close()
        flows.clear()
    }

    private inner class Flow(
        val clientIp: ByteArray, val clientPort: Int,
        val dstIp: ByteArray, val dstPort: Int, val key: String,
    ) {
        private val socket = DatagramSocket()
        @Volatile private var closed = false
        @Volatile var lastUsed = System.currentTimeMillis()

        init {
            gw.protect(socket)
            socket.connect(InetAddress.getByAddress(dstIp), dstPort)
            Thread({ readLoop() }, "udp-$key").apply { isDaemon = true }.start()
        }

        fun send(data: ByteArray) {
            if (closed) return
            lastUsed = System.currentTimeMillis()
            try {
                socket.send(DatagramPacket(data, data.size))
            } catch (_: Exception) {
                close()
            }
        }

        private fun readLoop() {
            val buf = ByteArray(32767)
            try {
                while (!closed) {
                    val dp = DatagramPacket(buf, buf.size)
                    socket.receive(dp)
                    lastUsed = System.currentTimeMillis()
                    val reply = buf.copyOfRange(0, dp.length)
                    // Reply travels dst:dstPort -> client:clientPort
                    val ipPkt = PacketUtils.buildUdp(dstIp, dstPort, clientIp, clientPort, reply)
                    gw.writeToTun(ipPkt)
                    gw.emit(ipPkt)
                }
            } catch (_: Exception) {
                // socket closed or receive failed
            } finally {
                close()
            }
        }

        fun close() {
            if (closed) return
            closed = true
            try { socket.close() } catch (_: Exception) {}
            flows.remove(key)
        }
    }
}
