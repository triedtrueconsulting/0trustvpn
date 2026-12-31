package vpn.zerotrust.app

import android.Manifest
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private val state: AppState by viewModels()

    /** Broadcast receiver that listens to VpnService state updates. */
    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            val name = intent.getStringExtra(ZeroTrustVpnService.EXTRA_STATE) ?: return
            val line = intent.getStringExtra(ZeroTrustVpnService.EXTRA_STATUS_LINE) ?: ""
            val s = runCatching { ConnState.valueOf(name) }.getOrNull() ?: return
            state.updateTunnelState(s, line)
        }
    }

    /** VpnService.prepare() launcher — system VPN-consent dialog. */
    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                bringTunnelUp()
            } else {
                state.updateTunnelState(ConnState.Failed, "VPN permission denied")
            }
        }

    /** Notification permission (Android 13+). */
    private val notifPermLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            // The user's choice doesn't gate connect — the service runs
            // either way. If they declined, they just won't see the
            // persistent notification (which Android still requires for
            // foreground services, but renders silently).
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        maybeRequestNotificationPermission()
        ContextCompat.registerReceiver(
            this,
            stateReceiver,
            IntentFilter(ZeroTrustVpnService.BROADCAST_STATE),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )

        // If launched by BootReceiver with the "auto-connect" hint,
        // queue up an immediate tunnel-up after composition.
        val autoConnect = intent.getBooleanExtra("auto_connect_on_launch", false)

        setContent {
            ZeroTrustTheme {
                Surface(color = MaterialTheme.colorScheme.background) {
                    val viewModel: AppState = viewModel()
                    val ui by viewModel.ui.collectAsState()

                    LaunchedEffect(ui.loggedIn) {
                        if (ui.loggedIn) {
                            viewModel.refreshAccount()
                            viewModel.refreshRegions()
                            viewModel.refreshDevices()
                            viewModel.refreshNotices()
                            if (autoConnect && ui.tunnel == ConnState.Disconnected) {
                                requestConnect()
                            }
                        }
                    }

                    if (!ui.loggedIn) {
                        LoginScreen(ui = ui, onLogin = { viewModel.login(it) })
                    } else {
                        MainScreen(
                            ui = ui,
                            onConnect = { requestConnect() },
                            onDisconnect = { requestDisconnect() },
                            onSelectEntry = { viewModel.selectEntry(it) },
                            onSelectExit = { viewModel.selectExit(it) },
                            onSetObfuscate = { viewModel.setObfuscate(it) },
                            onSetMaxStealth = { viewModel.setMaxStealth(it) },
                            onLogout = { viewModel.logout() },
                            onRefreshDevices = { viewModel.refreshDevices() },
                            onRemoveDevice = { viewModel.removeDevice(it) },
                            onSetApiBase = { viewModel.setApiBase(it) },
                            onDismissError = { viewModel.setError(null) },
                            onDismissNotice = { viewModel.dismissNotice(it) },
                        )
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        unregisterReceiver(stateReceiver)
        super.onDestroy()
    }

    private fun maybeRequestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ActivityCompat.checkSelfPermission(
                this, Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    /** Kick the system VPN consent dialog (idempotent if already granted). */
    private fun requestConnect() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnConsentLauncher.launch(intent)
        } else {
            bringTunnelUp()
        }
    }

    private fun bringTunnelUp() {
        state.updateTunnelState(ConnState.Connecting, "Registering device with control plane…")
        lifecycleScope.launch {
            state.registerDevice().fold(
                onSuccess = { cfg ->
                    // Rendering the config can still throw — a malformed
                    // AllowedIPs set, an endpoint the library rejects — and
                    // by this point registerDevice may already have started
                    // the obfuscation relay. Without this the service is
                    // never told to connect, so nothing ever tells the relay
                    // to stop, and it sits holding a socket to the node with
                    // no tunnel in front of it.
                    runCatching { cfg.toLibraryConfig().toWgQuickString() }.fold(
                        onSuccess = { text ->
                            ZeroTrustVpnService.connect(this@MainActivity, text)
                        },
                        onFailure = { err ->
                            ObfsRelayHolder.stop()
                            state.updateTunnelState(
                                ConnState.Failed, err.message ?: "bad tunnel config")
                        },
                    )
                },
                onFailure = { err ->
                    ObfsRelayHolder.stop()
                    state.updateTunnelState(ConnState.Failed, err.message ?: "register failed")
                },
            )
        }
    }

    private fun requestDisconnect() {
        state.updateTunnelState(ConnState.Disconnecting, "")
        ZeroTrustVpnService.disconnect(this)
    }
}

// ----------------------------------------------------------------------------
//  LOGIN SCREEN
// ----------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LoginScreen(ui: UiState, onLogin: (String) -> Unit) {
    var token by remember { mutableStateOf("") }
    val focus = LocalFocusManager.current

    Column(
        Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(12.dp))
        Brand()
        Spacer(Modifier.height(32.dp))

        Text("Sign in with your token", style = MaterialTheme.typography.displayLarge)
        Text(
            "It is a single 16-character string: no email, no password and no " +
            "recovery flow. Keep it safe.",
            color = ZT_InkDim,
        )

        Spacer(Modifier.height(8.dp))

        OutlinedTextField(
            value = token,
            onValueChange = { token = it },
            label = { Text("Account token") },
            placeholder = { Text("XXXX-XXXX-XXXX-XXXX", fontFamily = ZT_Mono) },
            textStyle = LocalTextStyle.current.copy(fontFamily = ZT_Mono),
            singleLine = true,
            shape = ControlShape,
            colors = fieldColors(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth(),
        )

        if (ui.error != null) {
            Text(ui.error, color = ZT_TerraText, style = MaterialTheme.typography.bodySmall)
        }

        Button(
            onClick = { focus.clearFocus(); onLogin(token) },
            enabled = !ui.loading && token.isNotBlank(),
            modifier = Modifier.fillMaxWidth().height(52.dp),
            shape = ControlShape,
        ) {
            if (ui.loading) {
                CircularProgressIndicator(
                    color = MaterialTheme.colorScheme.onPrimary,
                    strokeWidth = 2.dp,
                    modifier = Modifier.size(20.dp),
                )
            } else {
                Text("Sign in")
            }
        }

        Spacer(Modifier.height(8.dp))
        // This used to say paying with Bitcoin was the only way in. There is a
        // free trial that needs no email, card or name, and a new customer
        // arriving here was told a dead end. No duration is named on purpose:
        // the trial length is an operator setting published by
        // /api/v1/config, and every other surface renders it from there —
        // a number typed into app copy is one an APK release cannot correct.
        Text(
            "No token yet? Start a free trial at 0trustvpn.com/trial — no " +
            "email, no card, no name. Or pay with Bitcoin at 0trustvpn.com: " +
            "you get the token straight away, and it activates once the " +
            "payment confirms.",
            color = ZT_InkFnt,
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(48.dp))
    }
}

// ----------------------------------------------------------------------------
//  MAIN SCREEN (logged-in)
// ----------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    ui: UiState,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onSelectEntry: (String) -> Unit,
    onSelectExit: (String?) -> Unit,
    onSetObfuscate: (Boolean) -> Unit,
    onSetMaxStealth: (Boolean) -> Unit,
    onLogout: () -> Unit,
    onRefreshDevices: () -> Unit,
    onRemoveDevice: (String) -> Unit,
    onSetApiBase: (String) -> Unit,
    onDismissError: () -> Unit,
    onDismissNotice: (Long) -> Unit,
) {
    var settingsOpen by remember { mutableStateOf(false) }

    Column(
        Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {

        Row(
            Modifier.fillMaxWidth().height(64.dp).padding(start = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Brand()
            Spacer(Modifier.weight(1f))
            IconButton(onClick = { settingsOpen = true }) {
                Icon(Icons.Outlined.Settings, "Settings", tint = ZT_InkDim)
            }
        }

        // Errors used to be shown on the login screen only, so anything that
        // went wrong after sign-in — a failed register, a device removal that
        // did not take — happened in silence.
        if (ui.error != null) ErrorBanner(ui.error, onDismissError)

        // Messages from the service. There is no email address on this
        // account, so this is the only place a renewal warning can appear.
        ui.notices.forEach { n ->
            NoticeBanner(notice = n, onDismiss = { onDismissNotice(n.id) })
        }

        ConnectionCard(ui = ui, onConnect = onConnect, onDisconnect = onDisconnect)
        RoutingCard(
            ui = ui,
            onSelectEntry = onSelectEntry,
            onSelectExit = onSelectExit,
        )
        ProtectionCard(ui, onSetObfuscate, onSetMaxStealth)
        AccountCard(ui = ui)
        DevicesCard(
            ui = ui,
            onRefresh = onRefreshDevices,
            onRemove = onRemoveDevice,
        )

        Text(
            "Switzerland, Iceland and Romania: three jurisdictions outside any " +
            "Eyes alliance",
            color = ZT_InkFnt,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 12.dp),
        )
        Spacer(Modifier.height(12.dp))
    }

    if (settingsOpen) {
        SettingsSheet(
            ui = ui,
            onDismiss = { settingsOpen = false },
            onLogout = { settingsOpen = false; onLogout() },
            onSetApiBase = onSetApiBase,
        )
    }
}

// ----------------------------------------------------------------------------
//  CARDS
// ----------------------------------------------------------------------------

private val CardShape = RoundedCornerShape(16.dp)
private val ControlShape = RoundedCornerShape(10.dp)

/** The one surface: a step up from the background and a hairline. */
@Composable
private fun Panel(
    spacing: Int = 12,
    padding: PaddingValues = PaddingValues(20.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        color = ZT_BgElev,
        shape = CardShape,
        border = BorderStroke(1.dp, ZT_Line),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            Modifier.padding(padding),
            verticalArrangement = Arrangement.spacedBy(spacing.dp),
            content = content,
        )
    }
}

@Composable
private fun PanelTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, color = ZT_Ink)
}

@Composable
private fun Hint(text: String, color: Color = ZT_InkFnt) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = color)
}

/**
 * A labelled switch. The whole row is the control, so TalkBack reads the name
 * with the state and the target is as wide as the card.
 */
@Composable
private fun SwitchRow(
    title: String,
    hint: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    hintColor: Color = ZT_InkFnt,
) {
    Row(
        Modifier
            .fillMaxWidth()
            .toggleable(value = checked, role = Role.Switch, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, color = ZT_Ink)
            Hint(hint, hintColor)
        }
        Spacer(Modifier.width(16.dp))
        Switch(
            checked = checked,
            onCheckedChange = null,
            colors = SwitchDefaults.colors(
                checkedThumbColor = ZT_Bg,
                checkedTrackColor = ZT_Amber,
                checkedBorderColor = ZT_Amber,
                uncheckedThumbColor = ZT_InkDim,
                uncheckedTrackColor = ZT_Raised,
                uncheckedBorderColor = ZT_InkFnt,
            ),
        )
    }
}

@Composable
private fun fieldColors() = OutlinedTextFieldDefaults.colors(
    focusedContainerColor = ZT_Bg,
    unfocusedContainerColor = ZT_Bg,
    focusedBorderColor = ZT_Amber,
    unfocusedBorderColor = ZT_Line,
    unfocusedLabelColor = ZT_InkDim,
    unfocusedPlaceholderColor = ZT_InkFnt,
    focusedPlaceholderColor = ZT_InkFnt,
)

@Composable
private fun ConnectionCard(ui: UiState, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    Panel(spacing = 0, padding = PaddingValues(0.dp)) {
        Column(
            Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    val (dotColor, label) = when (ui.tunnel) {
                        ConnState.Connected     -> ZT_MossText to "Connected"
                        ConnState.Connecting    -> ZT_Amber to "Connecting"
                        ConnState.Disconnecting -> ZT_Amber to "Disconnecting"
                        ConnState.Failed        -> ZT_TerraText to "Not connected"
                        ConnState.Disconnected  -> ZT_InkFnt to "Disconnected"
                    }
                    Box(
                        Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(dotColor),
                    )
                    Spacer(Modifier.width(12.dp))
                    Text(label, style = MaterialTheme.typography.headlineMedium, color = ZT_Ink)
                }
                if (ui.statusLine.isNotBlank()) {
                    Hint(
                        ui.statusLine,
                        if (ui.tunnel == ConnState.Failed) ZT_TerraText else ZT_InkDim,
                    )
                }
            }

            val isOn = ui.tunnel == ConnState.Connected
            val isBusy = ui.tunnel == ConnState.Connecting || ui.tunnel == ConnState.Disconnecting

            // Disconnecting is an ordinary thing to do, so it is quiet rather
            // than red; amber stays on the one action the screen is for.
            Button(
                onClick = { if (isOn) onDisconnect() else onConnect() },
                enabled = !isBusy,
                modifier = Modifier.fillMaxWidth().height(52.dp),
                shape = ControlShape,
                border = if (isOn) BorderStroke(1.dp, ZT_Line) else null,
                colors = if (isOn)
                    ButtonDefaults.buttonColors(containerColor = ZT_Raised, contentColor = ZT_Ink)
                else ButtonDefaults.buttonColors(
                    disabledContainerColor = ZT_Raised, disabledContentColor = ZT_InkDim),
            ) {
                Text(
                    when {
                        isBusy -> "Working…"
                        isOn -> "Disconnect"
                        ui.tunnel == ConnState.Failed -> "Try again"
                        else -> "Connect"
                    },
                )
            }
        }

        HorizontalDivider(color = ZT_Line)
        RouteChart(
            entry = ui.entryRegion,
            exit = ui.exitRegion,
            live = ui.tunnel == ConnState.Connected,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RoutingCard(
    ui: UiState,
    onSelectEntry: (String) -> Unit,
    onSelectExit: (String?) -> Unit,
) {
    Panel(spacing = 16) {
        PanelTitle("Route")

        RegionDropdown(
            label = "Entry",
            value = ui.entryRegion,
            regions = ui.regions,
            onSelect = onSelectEntry,
        )

        val multihop = ui.exitRegion != null
        SwitchRow(
            title = "Multi-hop",
            hint = if (multihop) "Traffic enters one country and exits another"
                   else "Off: your tunnel ends at the entry node",
            checked = multihop,
            onChange = { on ->
                if (on) {
                    // Default exit = first region that isn't the entry
                    val firstDifferent = ui.regions.firstOrNull { it.code != ui.entryRegion }
                    onSelectExit(firstDifferent?.code ?: ui.entryRegion)
                } else {
                    onSelectExit(null)
                }
            },
        )

        if (multihop) {
            RegionDropdown(
                label = "Exit",
                value = ui.exitRegion ?: "",
                regions = ui.regions.filter { it.code != ui.entryRegion },
                onSelect = onSelectExit,
            )
        }

        // A single-VPS test deployment answers to all three region codes
        // from one machine. The route is real and worth testing; the
        // privacy property is not there, and saying "enters one country,
        // exits another" over the top of it would be a plain lie.
        if (multihop && ui.sameHostRoute) {
            Hint(
                "Entry and exit resolved to the SAME host — this control " +
                "plane is a test deployment. Routing works; nothing is hidden.",
                ZT_TerraText,
            )
        }
    }
}

@Composable
private fun ProtectionCard(
    ui: UiState,
    onSetObfuscate: (Boolean) -> Unit,
    onSetMaxStealth: (Boolean) -> Unit,
) {
    Panel(spacing = 16) {
        PanelTitle("Protection")
        // The switch shows the SETTING; this line shows what is actually
        // happening. They disagree whenever the node this tunnel landed on
        // runs no relay, and showing only the switch would let a tick mark
        // imply the traffic is unrecognizable when it is plain WireGuard.
        SwitchRow(
            title = "Stealth",
            hint = when {
                ui.obfuscationActive ->
                    "On — a network filter cannot tell this is WireGuard, " +
                    "and HTTPS takes over where UDP is blocked."
                ui.obfuscate && ui.tunnel == ConnState.Connected ->
                    "Requested, but this node runs no relay — connected " +
                    "directly and identifiable as WireGuard."
                ui.obfuscate ->
                    "Disguises the connection and gets it through networks " +
                    "that block VPNs."
                else ->
                    "Off — your network can tell this is a VPN."
            },
            checked = ui.obfuscate,
            onChange = onSetObfuscate,
            hintColor = if (ui.obfuscate && !ui.obfuscationActive &&
                            ui.tunnel == ConnState.Connected) ZT_TerraText else ZT_InkFnt,
        )
        if (ui.obfuscate) SwitchRow(
            title = "Maximum stealth",
            hint = "HTTPS only, and every packet the same size. Slower, and " +
                   "uses more data. Applies the next time you connect.",
            checked = ui.maxStealth,
            onChange = onSetMaxStealth,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RegionDropdown(
    label: String,
    value: String,
    regions: List<Region>,
    onSelect: (String) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    val current = regions.firstOrNull { it.code == value }

    ExposedDropdownMenuBox(
        expanded = expanded,
        onExpandedChange = { expanded = it },
        modifier = Modifier.fillMaxWidth(),
    ) {
        OutlinedTextField(
            value = current?.name ?: value.uppercase(),
            onValueChange = {},
            readOnly = true,
            label = { Text(label) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
            shape = ControlShape,
            colors = fieldColors(),
            modifier = Modifier
                .fillMaxWidth()
                .menuAnchor(),
        )
        ExposedDropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
        ) {
            regions.forEach { r ->
                DropdownMenuItem(
                    text = { Text(r.name) },
                    onClick = { onSelect(r.code); expanded = false },
                )
            }
        }
    }
}

@Composable
private fun AccountCard(ui: UiState) {
    val acct = ui.account ?: return
    Panel {
        PanelTitle("Account")
        kv("Token", acct.token.take(4) + "-****-****-" + acct.token.takeLast(4))
        kv("Subscription", acct.mode.replaceFirstChar { it.uppercase() })
        kv("Expires in", "${acct.daysRemaining} " +
            if (acct.daysRemaining == 1) "day" else "days")
        // The cap is per-plan: a trial account gets fewer devices than a
        // paid one. Printing a constant "8" told trial customers a number
        // the API would then refuse to honour.
        kv("Devices", if (acct.maxDevices > 0)
                          "${acct.deviceCount} / ${acct.maxDevices}"
                      else "${acct.deviceCount}")

        // Where to renew. The desktop client can open an invoice itself
        // (`0trust topup`); this app deliberately does not, because a
        // purchase flow for a subscription inside a store app is a
        // decision with App Store and Play billing consequences that
        // belong to the operator, not to this code. What it must not do
        // is show a countdown to zero and leave the customer to work out
        // what to do about it — the service's own expiry notice names
        // this address, so the app says the same thing.
        Hint(
            "Renew at 0trustvpn.com with this same token — paid time " +
            "stacks on whatever is left, and nothing needs reinstalling.",
        )
    }
}

@Composable
private fun kv(k: String, v: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(k, color = ZT_InkDim)
        Spacer(Modifier.weight(1f))
        Text(v, color = ZT_Ink, fontFamily = ZT_Mono, fontSize = 13.sp)
    }
}

// ----------------------------------------------------------------------------
//  Devices
// ----------------------------------------------------------------------------

/**
 * The registered devices, and a way to remove one.
 *
 * Without this the device cap is a dead end. Registration is capped, the app
 * had no list and no delete, and a customer who had used their slots from
 * other machines got a 403 with no way to act on it from the phone in their
 * hand. The desktop client has had `0trust devices` and `0trust remove` from
 * the start; this is the same thing.
 */
@Composable
private fun DevicesCard(
    ui: UiState,
    onRefresh: () -> Unit,
    onRemove: (String) -> Unit,
) {
    var confirming by remember { mutableStateOf<Device?>(null) }

    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            PanelTitle("Devices")
            Spacer(Modifier.weight(1f))
            if (ui.devicesLoading) {
                CircularProgressIndicator(
                    color = ZT_InkFnt, strokeWidth = 2.dp,
                    modifier = Modifier.size(16.dp),
                )
            } else {
                TextButton(onClick = onRefresh, contentPadding = PaddingValues(0.dp)) {
                    Text("Refresh", color = ZT_Amber, fontSize = 13.sp)
                }
            }
        }

        if (ui.devices.isEmpty() && !ui.devicesLoading) {
            Text(
                "No devices registered yet. Connecting from this phone registers it.",
                color = ZT_InkFnt, fontSize = 12.sp,
            )
        }

        ui.devices.forEach { d ->
            val isThis = d.pubkey == ui.thisDevicePubkey
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        if (isThis) "${d.name} (this phone)" else d.name.ifBlank { "unnamed" },
                        color = ZT_Ink, fontSize = 14.sp,
                    )
                    Text(
                        buildString {
                            append(d.meshIp)
                            if (d.multihop && d.entryNode != null && d.exitNode != null) {
                                append("  ·  ${d.entryNode} → ${d.exitNode}")
                            }
                        },
                        color = ZT_InkFnt, fontSize = 12.sp,
                        fontFamily = ZT_Mono,
                    )
                }
                // Removing this phone's own registration mid-session would
                // drop the tunnel and leave the UI claiming it was up.
                // Sign out does that deliberately; this button should not
                // do it by accident.
                IconButton(
                    onClick = { confirming = d },
                    enabled = !isThis || ui.tunnel == ConnState.Disconnected,
                ) {
                    Icon(
                        Icons.Outlined.Delete,
                        contentDescription = "Remove ${d.name}",
                        tint = if (isThis && ui.tunnel != ConnState.Disconnected)
                                   ZT_Line else ZT_InkDim,
                    )
                }
            }
        }
    }

    confirming?.let { d ->
        AlertDialog(
            onDismissRequest = { confirming = null },
            containerColor = ZT_BgElev,
            title = {
                Text("Remove this device?", style = MaterialTheme.typography.headlineSmall,
                     color = ZT_Ink)
            },
            text = {
                Text(
                    "${d.name.ifBlank { "This device" }} will lose its tunnel and free " +
                    "a slot on your account. It can register again at any time.",
                    color = ZT_InkDim,
                )
            },
            confirmButton = {
                TextButton(onClick = { onRemove(d.pubkey); confirming = null }) {
                    Text("Remove", color = ZT_TerraText)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirming = null }) {
                    Text("Cancel", color = ZT_InkDim)
                }
            },
        )
    }
}

/**
 * One message from the service. Severity picks the accent: info is quiet,
 * warning is amber, urgent is terracotta — the same three the control plane
 * stores and the desktop GUI renders.
 */
/**
 * The renewal link out of a notice body, or null.
 *
 * The phone shows the sweeper's expiry warning and had nowhere to send the
 * customer: no command line for `0trust topup`, and the website's Begin flow
 * opens a NEW account rather than extending this one. The control plane now
 * names a page in the notice itself, so the URL is read from the message
 * rather than written down a second time here — change it in sweep.py and the
 * app follows.
 *
 * Deliberately narrow: our own host only, and a path of unreserved characters
 * only. A notice is operator-supplied text, and a banner that will open any
 * URL a message asks it to is a phishing surface handed to whoever can post
 * one. No '@', so the host cannot be turned into userinfo for somewhere else.
 */
private val NOTICE_LINK = Regex("""0trustvpn\.com(/[A-Za-z0-9/_.-]*)""")

internal fun noticeLink(body: String): String? =
    NOTICE_LINK.find(body)?.let { "https://0trustvpn.com" + it.groupValues[1] }

@Composable
private fun NoticeBanner(notice: NoticeResponse, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val link = remember(notice.body) { noticeLink(notice.body) }
    val accent = when (notice.severity) {
        "urgent"  -> ZT_Terra
        "warning" -> ZT_Amber.copy(alpha = .5f)
        else      -> ZT_Line
    }
    Row(
        Modifier
            .fillMaxWidth()
            .background(ZT_BgElev, CardShape)
            .border(1.dp, accent, CardShape)
            .padding(start = 20.dp, top = 16.dp, bottom = 16.dp, end = 4.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                notice.subject,
                color = if (notice.severity == "urgent") ZT_TerraText else ZT_Ink,
                style = MaterialTheme.typography.titleMedium,
            )
            if (notice.body.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                Hint(notice.body, ZT_InkDim)
            }
            if (link != null) {
                Spacer(Modifier.height(8.dp))
                TextButton(
                    onClick = {
                        runCatching {
                            context.startActivity(
                                Intent(Intent.ACTION_VIEW, Uri.parse(link))
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        }
                    },
                    contentPadding = PaddingValues(0.dp),
                ) {
                    Text("Open $link", color = ZT_Amber, fontSize = 13.sp)
                }
            }
        }
        TextButton(onClick = onDismiss) {
            Text("Dismiss", color = ZT_InkDim, fontSize = 13.sp)
        }
    }
}

@Composable
private fun ErrorBanner(message: String, onDismiss: () -> Unit) {
    Surface(
        color = ZT_BgElev,
        shape = CardShape,
        border = BorderStroke(1.dp, ZT_Terra),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.padding(start = 20.dp, top = 8.dp, bottom = 8.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(message, color = ZT_Ink, modifier = Modifier.weight(1f))
            IconButton(onClick = onDismiss) {
                Icon(Icons.Outlined.Close, contentDescription = "Dismiss", tint = ZT_InkDim)
            }
        }
    }
}

// ----------------------------------------------------------------------------
//  Settings sheet
// ----------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsSheet(
    ui: UiState,
    onDismiss: () -> Unit,
    onLogout: () -> Unit,
    onSetApiBase: (String) -> Unit,
) {
    val ctx = LocalContext.current
    var autoConnect by remember {
        mutableStateOf(
            AppState.encryptedPrefs(ctx)
                .getBoolean(TunnelBootstrap.KEY_AUTO_CONNECT, false)
        )
    }
    var apiBase by remember(ui.apiBase) { mutableStateOf(ui.apiBase) }

    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = ZT_BgElev) {
        Column(
            Modifier
                .padding(horizontal = 24.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text("Settings", style = MaterialTheme.typography.headlineMedium, color = ZT_Ink)

            SwitchRow(
                title = "Reconnect after restart",
                hint = "Brings the tunnel back up when the phone boots. Android can " +
                    "delay or skip this; Always-on VPN below is the reliable version.",
                checked = autoConnect,
                onChange = {
                    autoConnect = it
                    AppState.encryptedPrefs(ctx).edit()
                        .putBoolean(TunnelBootstrap.KEY_AUTO_CONNECT, it).apply()
                },
            )

            // Always-on + block-without-VPN is the system's own kill switch,
            // and it is stronger than anything an app can do for itself. We
            // cannot toggle it from here — only the user can, in Settings —
            // so the honest thing is to say so and open the right screen.
            Column(Modifier.fillMaxWidth()) {
                Text("Always-on VPN", color = ZT_Ink)
                Hint(
                    "Android can hold the tunnel open and block traffic whenever it " +
                    "is down — a kill switch the app cannot be talked out of. It has " +
                    "to be switched on in system settings.",
                )
                Spacer(Modifier.height(8.dp))
                TextButton(
                    onClick = {
                        runCatching {
                            ctx.startActivity(
                                Intent(Settings.ACTION_VPN_SETTINGS)
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            )
                        }
                    },
                    contentPadding = PaddingValues(0.dp),
                ) {
                    Text("Open VPN settings", color = ZT_Amber)
                }
            }

            HorizontalDivider(color = ZT_Line)

            // build.gradle.kts has always said a self-hosted deployment could
            // be pointed at from here. The preference was read on every start
            // and there was nothing anywhere that could write it.
            Column(Modifier.fillMaxWidth()) {
                Text("Control plane", color = ZT_Ink)
                Hint(
                    "Leave this alone unless you run your own 0trust deployment. " +
                    "HTTPS only — the account token is a bearer credential.",
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = apiBase,
                    onValueChange = { apiBase = it },
                    singleLine = true,
                    label = { Text("Address") },
                    shape = ControlShape,
                    colors = fieldColors(),
                    placeholder = { Text(BuildConfig.DEFAULT_API_BASE) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Row {
                    TextButton(
                        onClick = { onSetApiBase(apiBase) },
                        enabled = apiBase.trim().trimEnd('/') != ui.apiBase,
                        contentPadding = PaddingValues(0.dp),
                    ) {
                        Text("Save", color = ZT_Amber)
                    }
                    TextButton(onClick = {
                        apiBase = BuildConfig.DEFAULT_API_BASE
                        onSetApiBase("")
                    }) {
                        Text("Reset", color = ZT_InkDim)
                    }
                }
            }

            HorizontalDivider(color = ZT_Line)

            TextButton(onClick = onLogout, contentPadding = PaddingValues(0.dp)) {
                Text("Sign out", color = ZT_TerraText)
            }
            Hint(
                "Signing out stops the tunnel and forgets the token and this " +
                "device's key. There is no recovery — keep your token.",
            )

            Hint("0trustvpn ${BuildConfig.VERSION_NAME}")
            Spacer(Modifier.height(24.dp))
        }
    }
}

// ----------------------------------------------------------------------------
//  Brand mark
// ----------------------------------------------------------------------------

@Composable
private fun Brand() {
    Row {
        Text("0", fontFamily = ZT_Mono, fontWeight = FontWeight.Bold,
             fontSize = 18.sp, color = ZT_Amber)
        Text("trustvpn", fontFamily = ZT_Mono, fontWeight = FontWeight.Bold,
             fontSize = 18.sp, color = ZT_Ink)
    }
}
