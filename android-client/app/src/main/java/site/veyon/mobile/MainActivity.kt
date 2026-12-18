package site.veyon.mobile

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.net.URL
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var sessionStore: CloudSessionStore
    private lateinit var serverInput: EditText
    private lateinit var usernameInput: EditText
    private lateinit var passwordInput: EditText
    private lateinit var statusText: TextView
    private lateinit var devicesText: TextView
    private lateinit var deviceIdInput: EditText
    @Volatile private var relayClient: RelayClient? = null
    private var session: CloudSession? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        sessionStore = CloudSessionStore(this)
        session = sessionStore.load()

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }

        val title = TextView(this).apply {
            text = "Veyon Mobile"
            textSize = 26f
        }
        content.addView(title, matchWrap())

        val subtitle = TextView(this).apply {
            text = "Gestion sécurisée des PC Windows"
            textSize = 14f
        }
        content.addView(subtitle, spaced())

        serverInput = EditText(this).apply {
            hint = "URL HTTPS du Worker Cloudflare"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
        }
        content.addView(serverInput, spaced())

        usernameInput = EditText(this).apply {
            hint = "Nom de compte"
            inputType = InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
        }
        content.addView(usernameInput, spaced())

        passwordInput = EditText(this).apply {
            hint = "Mot de passe"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setSingleLine(true)
        }
        content.addView(passwordInput, spaced())

        content.addView(actionButton("Créer un compte") {
            val username = usernameInput.text.toString()
            val password = passwordInput.text.toString().toCharArray()
            passwordInput.text.clear()
            perform("Création du compte...", { password.fill('\u0000') }) { client ->
                client.registerAccount(username, password)
                "Compte créé. Connecte-toi maintenant."
            }
        }, spaced())

        content.addView(actionButton("Se connecter") {
            val username = usernameInput.text.toString()
            val password = passwordInput.text.toString().toCharArray()
            passwordInput.text.clear()
            perform("Connexion...", { password.fill('\u0000') }) { client ->
                val loggedIn = client.login(username, password)
                sessionStore.save(loggedIn)
                session = loggedIn
                val devices = client.listDevices(loggedIn)
                runOnUiThread { renderDevices(devices) }
                "Connecté en tant que ${loggedIn.username}."
            }
        }, spaced())

        content.addView(actionButton("Actualiser les PC") {
            perform("Chargement des PC...") { client ->
                val active = requireSession()
                val devices = client.listDevices(active)
                runOnUiThread { renderDevices(devices) }
                "Liste des PC actualisée."
            }
        }, spaced())

        content.addView(actionButton("Créer un code d'association") {
            perform("Création du code...") { client ->
                val code = client.createPairingCode(requireSession())
                "Code : ${code.code}\nValable ${code.expiresInSeconds / 60} min."
            }
        }, spaced())

        deviceIdInput = EditText(this).apply {
            hint = "ID du PC à connecter"
            inputType = InputType.TYPE_CLASS_TEXT
            setSingleLine(true)
        }
        content.addView(deviceIdInput, spaced())

        content.addView(actionButton("Établir une connexion sécurisée") {
            val deviceId = deviceIdInput.text.toString().trim()
            val workerAddress = serverInput.text.toString().trim()
            if (deviceId.isBlank()) {
                statusText.text = "Entre l'ID du PC à connecter."
            } else {
                perform("Préparation de la connexion sécurisée...") { client ->
                    val active = requireSession()
                    val agentKey = Base64Url.decode(client.getDeviceIdentityKey(active, deviceId))
                    try {
                        val next = RelayClient(
                            URL(workerAddress),
                            active.token,
                            active.accountId,
                            deviceId,
                            agentKey,
                            object : RelayListener {
                                override fun onStatus(message: String) {
                                    runOnUiThread { statusText.text = message }
                                }

                                override fun onAuthenticated() {
                                    runOnUiThread {
                                        statusText.text = "Connexion chiffrée établie. Le contrôle distant n'est pas encore implémenté."
                                    }
                                }

                                override fun onFailure(message: String) {
                                    runOnUiThread { statusText.text = "Relais : $message" }
                                }
                            }
                        )
                        relayClient?.close()
                        relayClient = next
                        next.connect()
                    } finally {
                        agentKey.fill(0)
                    }
                    "Connexion au relais en cours..."
                }
            }
        }, spaced())

        content.addView(actionButton("Fermer la connexion sécurisée") {
            relayClient?.close()
            relayClient = null
            statusText.text = "Connexion sécurisée fermée."
        }, spaced())

        content.addView(actionButton("Se déconnecter") {
            perform("Déconnexion...") { client ->
                relayClient?.close()
                relayClient = null
                val active = requireSession()
                client.logout(active)
                sessionStore.clear()
                session = null
                runOnUiThread { devicesText.text = "Aucun PC chargé." }
                "Déconnecté."
            }
        }, spaced())

        statusText = TextView(this).apply {
            textSize = 14f
            text = if (session == null) {
                "Entre l'adresse HTTPS de ton Worker pour commencer."
            } else {
                "Session enregistrée pour ${session?.username}. Renseigne l'URL du Worker."
            }
        }
        content.addView(statusText, spaced())

        val devicesTitle = TextView(this).apply {
            text = "Ordinateurs associés"
            textSize = 18f
        }
        content.addView(devicesTitle, spaced())

        devicesText = TextView(this).apply {
            text = "Aucun PC chargé."
            textSize = 14f
        }
        content.addView(devicesText, spaced())

        val scroll = ScrollView(this).apply {
            addView(content)
        }
        setContentView(scroll)
    }

    override fun onDestroy() {
        relayClient?.close()
        relayClient = null
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun api(): CloudApiClient {
        val value = serverInput.text.toString().trim()
        require(value.isNotBlank()) { "Entre l'URL HTTPS de ton Worker Cloudflare." }
        val normalized = if (value.endsWith("/")) value else "$value/"
        return CloudApiClient(URL(normalized))
    }

    private fun requireSession(): CloudSession =
        session ?: throw IllegalStateException("Connecte-toi d'abord.")

    private fun perform(
        startMessage: String,
        onSetupFailure: (() -> Unit)? = null,
        action: (CloudApiClient) -> String
    ) {
        val client = try {
            api()
        } catch (error: Exception) {
            onSetupFailure?.invoke()
            statusText.text = "Erreur : ${error.message ?: error.javaClass.simpleName}"
            return
        }
        statusText.text = startMessage
        executor.execute {
            try {
                val result = action(client)
                runOnUiThread { statusText.text = result }
            } catch (error: Exception) {
                val message = error.message ?: error.javaClass.simpleName
                runOnUiThread { statusText.text = "Erreur : $message" }
            }
        }
    }

    private fun renderDevices(devices: List<CloudDevice>) {
        devicesText.text = if (devices.isEmpty()) {
            "Aucun PC associé."
        } else {
            devices.joinToString("\n\n") { device ->
                val lastSeen = device.lastSeenAt?.let { "Dernière activité : $it" } ?: "Jamais connecté"
                "${device.name}\nID : ${device.id}\n$lastSeen"
            }
        }
    }

    private fun actionButton(label: String, action: () -> Unit): Button =
        Button(this).apply {
            text = label
            setOnClickListener { action() }
        }

    private fun matchWrap() = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    )

    private fun spaced() = matchWrap().apply {
        bottomMargin = dp(10)
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()
}
