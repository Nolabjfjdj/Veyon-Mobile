package site.veyon.mobile

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import java.net.URI
import java.net.URL
import java.util.UUID
import java.util.concurrent.TimeUnit

internal interface RelayListener {
    fun onStatus(message: String)
    fun onAuthenticated()
    fun onFailure(message: String)
}

internal class RelayClient(
    workerUrl: URL,
    private val sessionToken: String,
    private val accountId: Long,
    private val deviceId: String,
    agentIdentitySpki: ByteArray,
    private val listener: RelayListener
) : AutoCloseable {
    private val agentIdentitySpki = agentIdentitySpki.copyOf()
    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()

    private val relayUrl: String
    @Volatile private var socket: WebSocket? = null
    @Volatile private var handshake: MobileHandshake? = null
    @Volatile private var mobileSession: MobileSession? = null
    @Volatile private var authenticated = false
    @Volatile private var closed = false

    init {
        require(workerUrl.protocol.equals("https", ignoreCase = true)) {
            "Le relais doit utiliser HTTPS."
        }
        require(workerUrl.userInfo == null && workerUrl.host.isNotBlank())
        require(sessionToken.isNotBlank() && accountId > 0)
        require(UUID.fromString(deviceId).toString() == deviceId && deviceId == deviceId.lowercase())
        val uri = URI(
            "wss",
            null,
            workerUrl.host,
            if (workerUrl.port == -1) 443 else workerUrl.port,
            "/v1/devices/$deviceId/relay",
            null,
            null
        )
        relayUrl = uri.toASCIIString()
    }

    fun connect() {
        check(!closed) { "La connexion a déjà été fermée." }
        check(socket == null) { "Une connexion est déjà en cours." }
        listener.onStatus("Ouverture du relais sécurisé...")
        val request = Request.Builder()
            .url(relayUrl)
            .header("Authorization", "Bearer $sessionToken")
            .build()
        socket = httpClient.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                try {
                    val identity = AndroidIdentityStore.getOrCreate()
                    val state = MobileHandshake.create(accountId, deviceId, identity)
                    handshake = state
                    check(webSocket.send(ByteString.of(*state.hello))) {
                        "Impossible d'envoyer le message initial."
                    }
                    listener.onStatus("Relais ouvert. Vérification cryptographique...")
                } catch (error: Exception) {
                    fail(webSocket, error)
                }
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                try {
                    handleBinaryMessage(webSocket, bytes.toByteArray())
                } catch (error: Exception) {
                    fail(webSocket, error)
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                fail(webSocket, IllegalStateException("Le relais a envoyé un message texte inattendu."))
            }

            override fun onFailure(webSocket: WebSocket, error: Throwable, response: Response?) {
                cleanup()
                if (!closed) listener.onFailure(
                    response?.let { "Connexion relais refusée (HTTP ${it.code})." }
                        ?: "Connexion relais impossible : ${error.message ?: error.javaClass.simpleName}"
                )
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                cleanup()
                if (!closed && authenticated) listener.onStatus("Connexion relais fermée.")
            }
        })
    }

    private fun handleBinaryMessage(webSocket: WebSocket, frame: ByteArray) {
        if (closed || frame.isEmpty()) return
        when (frame[0].toInt() and 0xff) {
            0x02 -> {
                if (frame.size < 62 || !matchesSession(frame.copyOfRange(46, 62))) return
                check(mobileSession == null) { "La réponse de handshake a déjà été reçue." }
                val state = checkNotNull(handshake) { "Handshake mobile absent." }
                val session = state.complete(frame, agentIdentitySpki)
                handshake = null
                mobileSession = session
                val confirmation = session.createKeyConfirmation()
                try {
                    check(webSocket.send(ByteString.of(*confirmation))) {
                        "Impossible d'envoyer la confirmation chiffrée."
                    }
                } finally {
                    confirmation.fill(0)
                }
                listener.onStatus("Clés dérivées. Confirmation mutuelle en cours...")
            }
            0x01 -> {
                if (frame.size < 18 || !matchesSession(frame.copyOfRange(2, 18))) return
                val session = checkNotNull(mobileSession) { "Trame chiffrée reçue avant le handshake." }
                if (!authenticated) {
                    session.verifyAgentConfirmation(frame)
                    authenticated = true
                    listener.onAuthenticated()
                }
            }
        }
    }

    private fun matchesSession(candidate: ByteArray): Boolean {
        val expected = mobileSession?.sessionId ?: handshake?.sessionId ?: return false
        if (candidate.size != expected.size) return false
        var difference = 0
        for (index in expected.indices) {
            difference = difference or (candidate[index].toInt() xor expected[index].toInt())
        }
        return difference == 0
    }

    private fun fail(webSocket: WebSocket, error: Throwable) {
        webSocket.close(1008, "Protocol validation failed")
        cleanup()
        if (!closed) listener.onFailure(error.message ?: error.javaClass.simpleName)
    }

    private fun cleanup() {
        handshake?.close()
        handshake = null
        mobileSession?.close()
        mobileSession = null
        authenticated = false
    }

    override fun close() {
        if (closed) return
        closed = true
        socket?.close(1000, "Client closed")
        socket = null
        cleanup()
        agentIdentitySpki.fill(0)
        httpClient.dispatcher.cancelAll()
        httpClient.connectionPool.evictAll()
    }
}
