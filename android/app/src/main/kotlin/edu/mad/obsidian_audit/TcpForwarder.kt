package edu.mad.obsidian_audit

import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random

/**
 * A minimal userspace TCP forwarder for the no-root capture engine. For each
 * client connection seen on the TUN it opens a protected [Socket] to the real
 * destination, answers the handshake, relays the byte stream both ways, and
 * tracks sequence/acknowledgement numbers so apps see a working connection.
 *
 * Best-effort, not a full RFC 793 stack: it assumes in-order delivery (true on a
 * local TUN), advertises a fixed window, and does not retransmit. Good enough to
 * carry ordinary app traffic and capture it; heavy or lossy connections may
 * stutter. Authorized testing only.
 */
class TcpForwarder(private val gw: TunGateway) {
    private val conns = ConcurrentHashMap<String, Conn>()
    private val mask = 0xffffffffL

    fun handle(packet: ByteArray) {
        val src = PacketUtils.srcAddr(packet)
        val dst = PacketUtils.dstAddr(packet)
        val sPort = PacketUtils.srcPort(packet)
        val dPort = PacketUtils.dstPort(packet)
        val flags = PacketUtils.tcpFlags(packet)
        val seq = PacketUtils.tcpSeq(packet)
        val payOff = PacketUtils.tcpPayloadOffset(packet)
        val payLen = PacketUtils.tcpPayloadLength(packet)
        val key = "$sPort>${PacketUtils.ipToString(dst)}:$dPort"

        val isSyn = flags and PacketUtils.SYN != 0
        val isFin = flags and PacketUtils.FIN != 0
        val isRst = flags and PacketUtils.RST != 0

        if (isSyn && flags and PacketUtils.ACK == 0) {
            conns[key]?.close()
            val c = Conn(src, sPort, dst, dPort, key, seq)
            conns[key] = c
            c.start()
            return
        }
        val c = conns[key] ?: return
        if (isRst) { c.close(); return }
        if (payLen > 0 && payOff + payLen <= packet.size) {
            c.onClientData(seq, packet.copyOfRange(payOff, payOff + payLen))
        }
        if (isFin) c.onClientFin(seq)
    }

    fun shutdown() {
        for (c in conns.values) c.close()
        conns.clear()
    }

    private inner class Conn(
        val clientIp: ByteArray, val clientPort: Int,
        val dstIp: ByteArray, val dstPort: Int, val key: String, clientIsn: Long,
    ) {
        private val socket = Socket()
        private var clientSeqNext = (clientIsn + 1) and mask // next byte expected from client
        private val myIsn = Random.nextLong(0, 0xffffffffL)
        private var mySeq = (myIsn + 1) and mask            // our next send seq
        @Volatile private var connected = false
        @Volatile private var closed = false
        @Volatile private var serverClosed = false
        private val pending = ByteArrayOutputStream()
        private val lock = Any()
        private val window = 65535

        fun start() {
            Thread({ connectAndRun() }, "tcp-$key").apply { isDaemon = true }.start()
        }

        private fun connectAndRun() {
            try {
                gw.protect(socket)
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress(java.net.InetAddress.getByAddress(dstIp), dstPort), 10000)
            } catch (_: Exception) {
                // Connection refused / unreachable: tell the client with a RST.
                sendFlags(PacketUtils.RST or PacketUtils.ACK)
                close()
                return
            }
            synchronized(lock) {
                // SYN-ACK: seq = our ISN, ack = client ISN + 1.
                val synAck = PacketUtils.buildTcp(dstIp, dstPort, clientIp, clientPort, myIsn, clientSeqNext, PacketUtils.SYN or PacketUtils.ACK, window)
                emitAndWrite(synAck)
                connected = true
                try {
                    if (pending.size() > 0) { socket.getOutputStream().write(pending.toByteArray()); socket.getOutputStream().flush(); pending.reset() }
                } catch (_: Exception) {}
            }
            readFromServer()
        }

        fun onClientData(seq: Long, data: ByteArray) {
            if (closed) return
            synchronized(lock) {
                // Retransmit of already-accepted bytes: just re-ack.
                if (seq != clientSeqNext) { sendAck(); return }
                try {
                    if (connected) {
                        socket.getOutputStream().write(data)
                        socket.getOutputStream().flush()
                    } else {
                        pending.write(data)
                    }
                    clientSeqNext = (clientSeqNext + data.size) and mask
                    sendAck()
                } catch (_: Exception) {
                    close()
                }
            }
        }

        fun onClientFin(seq: Long) {
            if (closed) return
            synchronized(lock) {
                clientSeqNext = (clientSeqNext + 1) and mask // FIN consumes one seq
                sendAck()
                try { if (connected) socket.shutdownOutput() } catch (_: Exception) {}
            }
            if (serverClosed) close()
        }

        private fun readFromServer() {
            val buf = ByteArray(32767)
            try {
                val input = socket.getInputStream()
                while (!closed) {
                    val n = input.read(buf)
                    if (n < 0) break
                    synchronized(lock) {
                        val chunk = buf.copyOfRange(0, n)
                        val seg = PacketUtils.buildTcp(dstIp, dstPort, clientIp, clientPort, mySeq, clientSeqNext, PacketUtils.ACK or PacketUtils.PSH, window, chunk)
                        emitAndWrite(seg)
                        mySeq = (mySeq + n) and mask
                    }
                }
            } catch (_: Exception) {
            } finally {
                synchronized(lock) {
                    serverClosed = true
                    // FIN to the client; FIN consumes one seq.
                    try {
                        val fin = PacketUtils.buildTcp(dstIp, dstPort, clientIp, clientPort, mySeq, clientSeqNext, PacketUtils.FIN or PacketUtils.ACK, window)
                        emitAndWrite(fin)
                        mySeq = (mySeq + 1) and mask
                    } catch (_: Exception) {}
                }
            }
        }

        private fun sendAck() {
            val ack = PacketUtils.buildTcp(dstIp, dstPort, clientIp, clientPort, mySeq, clientSeqNext, PacketUtils.ACK, window)
            emitAndWrite(ack)
        }

        private fun sendFlags(flags: Int) {
            synchronized(lock) {
                val p = PacketUtils.buildTcp(dstIp, dstPort, clientIp, clientPort, mySeq, clientSeqNext, flags, window)
                emitAndWrite(p)
            }
        }

        private fun emitAndWrite(pkt: ByteArray) {
            gw.writeToTun(pkt)
            gw.emit(pkt)
        }

        fun close() {
            if (closed) return
            closed = true
            try { socket.close() } catch (_: Exception) {}
            conns.remove(key)
        }
    }
}
