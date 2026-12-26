'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require poll';
'require ui';

// Package-owned rpcd endpoint; unlike luci.setInitAction it cannot control other services.
var callQeliServiceAction = rpc.declare({
	object: 'luci.qeli',
	method: 'service_action',
	params: [ 'action' ],
	expect: { result: false }
});

// Fresh init-visible intent without unloading the shared form's staged UCI cache.
var callQeliServiceStatus = rpc.declare({
	object: 'luci.qeli',
	method: 'service_status',
	params: [ 'peer_capabilities' ],
	expect: { '': {} }
});

var callQeliSecretStatus = rpc.declare({
	object: 'luci.qeli',
	method: 'secret_status',
	expect: { '': {} }
});

var callQeliSetSecret = rpc.declare({
	object: 'luci.qeli',
	method: 'set_secret',
	params: [ 'name', 'value' ],
	expect: { result: false }
});

var callQeliConfirmPolicy = rpc.declare({
    object: 'luci.qeli', method: 'confirm_router_policy', expect: { result: false }
});
var callQeliForgetRetained = rpc.declare({
    object: 'luci.qeli', method: 'forget_retained_secrets', expect: { result: false }
});

var callQeliClearSecret = rpc.declare({
	object: 'luci.qeli',
	method: 'clear_secret',
	params: [ 'name' ],
	expect: { result: false }
});

function svc(action) {
	return callQeliServiceAction(action).then(function (ok) {
		if (!ok) throw new Error(_('qeli: %s failed').format(action));
		ui.addNotification(null, E('p', _('qeli: %s requested').format(action)), 'info');
	});
}

// Validate before JSON/ubus: C-string transports can discard a NUL suffix.
function validateSecretValue(value) {
	if (value == null || value === '') return true; // leave the existing secret
	if (typeof value !== 'string') return _('The secret must be text.');
	if (/[\x00-\x1f\x7f]/.test(value)) return _('The secret must not contain ASCII control characters.');
	if (value.length > 4096) return _('The secret must contain at most 4096 UTF-8 bytes.');
	try {
		// Each percent triplet represents one UTF-8 byte; reject lone surrogates.
		if (encodeURIComponent(value).replace(/%[0-9A-F]{2}|./g, 'x').length > 4096)
			return _('The secret must contain at most 4096 UTF-8 bytes.');
	} catch (e) { return _('The secret must contain valid Unicode.'); }
	return true;
}

function setSecret(name, value) {
	var validation = validateSecretValue(value);
	if (validation !== true) return Promise.reject(new Error(validation));
	if (value == null || value === '') return Promise.resolve(); // leave the existing volatile secret
	return callQeliSetSecret(name, value).then(function (ok) {
		if (!ok) throw new Error(_('Failed to store the volatile %s secret.').format(name));
		ui.addNotification(null, E('p', _('Volatile %s secret updated. Restart qeli to apply it.').format(name)), 'info');
	});
}

function clearSecret(name) {
	return callQeliClearSecret(name).then(function (ok) {
		if (!ok) throw new Error(_('Failed to clear the volatile %s secret.').format(name));
		ui.addNotification(null, E('p', _('Volatile %s secret cleared.').format(name)), 'info');
	});
}

// Save stages session-local UCI changes; apply resolves only after commit/confirmation.
// Serialize all three controls so an overlapping Disconnect cannot be followed by
// the remainder of an older Connect. Failure does not poison the next request.
var serviceControlTail = Promise.resolve();

function controlService(action) {
	if (action !== 'connect' && action !== 'disconnect' && action !== 'restart')
		return Promise.reject(new Error(_('Unknown qeli service action.')));
	function operation() {
		if (action === 'restart') return svc('restart');
		var enabled = action === 'connect';
		uci.set('qeli', 'main', 'enabled', enabled ? '1' : '0');
		return uci.save()
			.then(function () { return uci.apply(); })
			.then(function () { return svc(enabled ? 'enable' : 'stop'); })
			.then(function () { return svc(enabled ? 'start' : 'disable'); });
	}
	var result = serviceControlTail.then(operation);
	serviceControlTail = result.catch(function () {});
	return result;
}

function statusText(running, enabled) {
	if (running === null) return _('Process status unavailable');
	if (running) return _('Process running');
	if (enabled === null) return _('○ stopped (autostart state unavailable)');
	return enabled ? _('○ stopped (autostart ON — starts again on boot)') : _('○ stopped');
}

function getTunnelStatus(peerCapabilities) {
    return callQeliServiceStatus(peerCapabilities === true).catch(function () { return {}; });
}

function tunnelText(status) {
    var tunnel = status && status.tunnel;
    if (!tunnel || tunnel.available !== true) return _('Tunnel status unavailable');
    switch (tunnel.state) {
    case 'connected': return _('Connected');
    case 'connecting': return _('Connecting');
    case 'reconnecting':
        return typeof tunnel.retry_in_secs === 'number' && tunnel.retry_in_secs > 0
            ? _('Reconnecting in %s s').format(tunnel.retry_in_secs) : _('Reconnecting');
    case 'stopped': return _('Stopped');
    case 'error': return _('Error');
    default: return _('Tunnel status unavailable');
    }
}

function tunnelColor(status) {
    var tunnel = status && status.tunnel;
    if (!tunnel || tunnel.available !== true) return '#666';
    if (tunnel.state === 'connected') return '#2e7d32';
    if (tunnel.state === 'connecting' || tunnel.state === 'reconnecting') return '#9a6700';
    return '#b71c1c';
}

function renderClientStatus() {
	return E('div', {}, [
		E('p', {}, [
			E('strong', { class: 'qeli-tunnel-status' }),
			E('span', { class: 'qeli-tunnel-device' }),
		]),
		E('p', { class: 'qeli-process-status' }),
	]);
}

function updateClientStatus(element, status) {
	var tunnel = element.querySelector('.qeli-tunnel-status');
	var device = element.querySelector('.qeli-tunnel-device');
	tunnel.textContent = tunnelText(status);
	tunnel.style.color = tunnelColor(status);
	device.textContent = status.tunnel && status.tunnel.available === true && status.tunnel.device
		? ' · ' + status.tunnel.device : '';
	element.querySelector('.qeli-process-status').textContent = statusText(
		typeof status.running === 'boolean' ? status.running : null,
		typeof status.enabled === 'boolean' ? status.enabled : null);
}

return view.extend({
	load: function () {
		return Promise.all([
			getTunnelStatus(true),
			L.resolveDefault(callQeliSecretStatus(), { pass: false, obfs_key: false })
		]);
	},

	render: function (data) {
		var status = data[0] || {};
		var secretStatus = data[1] || { pass: false, obfs_key: false };
		var m, s, o;

		m = new form.Map('qeli', _('qeli VPN client'),
			_('Dial out to a qeli server (REALITY / anti-DPI, post-quantum). ' +
			  'Enable <em>Route the whole LAN</em> to use the router as a full-tunnel gateway. ' +
			  'Get the connection from the server\'s <code>qeli://</code> link and the key from ' +
			  '<code>qeli show-identity</code>.'));

		// ── Status / control ──
		s = m.section(form.TypedSection, '_status');
		s.anonymous = true;
		s.render = function () {
			var primary = renderClientStatus();
			var reserve = renderClientStatus();
			var primaryTitle = E('h4', _('Primary tunnel'));
			var reserveSection = E('div', { class: 'qeli-reserve' }, [
				E('h4', _('FIN (backup)')), reserve,
			]);
			reserveSection.hidden = primaryTitle.hidden = true;
			function update(status) {
				// On an RPC failure retain the visible tunnel rows and clear their state.
				if (status.tunnel) reserveSection.hidden = primaryTitle.hidden = !status.reserve;
				updateClientStatus(primary, status);
				updateClientStatus(reserve, status.reserve || {});
			}
			var view = E('div', { class: 'cbi-section' }, [
				E('h3', _('Status')),
				primaryTitle, primary,
				E('div', { class: 'cbi-section-actions' }, [
					// Connect must set the UCI flag too: `start_service` returns immediately
					// when `qeli.main.enabled` is 0, so enable+start alone did nothing at all
					// and the button appeared broken. (C-21)
					E('button', { class: 'btn cbi-button-positive',
						click: ui.createHandlerFn(this, function () {
							return controlService('connect');
						}) }, _('Connect')),
					' ',
					// Disconnect clears the autostart intent as well. `stop` alone left
					// `enabled=1` and the rc.d symlink in place, so the tunnel returned on the
					// next boot while the UI had shown it as disconnected. (C-21)
					E('button', { class: 'btn cbi-button-negative',
						click: ui.createHandlerFn(this, function () {
							return controlService('disconnect');
						}) }, _('Disconnect')),
					' ',
					E('button', { class: 'btn',
						click: ui.createHandlerFn(this, function () { return controlService('restart'); }) }, _('Restart')),
				]),
				reserveSection,
			]);
			update(status);
			poll.add(function () {
				return getTunnelStatus().then(update);
			}, 5);
			return view;
		};

		// ── Connection ──
		s = m.section(form.NamedSection, 'main', 'qeli', _('Connection'));
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Enabled'), _('Start the tunnel on boot.'));
		o.rmempty = false;

		o = s.option(form.Value, 'server', _('Server'), _('host:port of the qeli server.'));
		o.placeholder = 'vpn.example.com:443';
		o.rmempty = false;

		const transport = s.option(form.ListValue, 'proto', _('Transport'));
		o = transport;
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.default = 'tcp';

		o = s.option(form.Value, 'user', _('Username'));

		// Underscored options are intentionally not UCI-backed. UCI is persistent flash;
		// these write through the package-owned RPC into root-only /var/run/qeli instead.
		o = s.option(form.Value, '_runtime_pass', _('Password'),
			_('RAM-only by default. The explicit Retain credentials option below enables persistent storage. Current state: %s. Leave empty to keep it unchanged.')
				.format(secretStatus.pass ? _('configured') : _('missing')));
		o.password = true;
		o.rmempty = true;
		o.cfgvalue = function () { return ''; };
		o.validate = function (sectionId, value) { return validateSecretValue(value); };
		o.write = function (sectionId, value) { return setSecret('pass', value); };
		o.remove = function () { return Promise.resolve(); };

		o = s.option(form.Button, '_clear_runtime_pass', _('Clear volatile password'));
		o.inputstyle = 'remove';
		o.onclick = function () { return clearSecret('pass'); };

		o = s.option(form.Value, 'key', _('Server key'),
			_('Server identity public key (hex) for pinning — <code>qeli show-identity</code>. ' +
			  'Empty / all-zero = TOFU (trust on first use).'));
		o.datatype = 'and(hexstring,maxlength(64))';

		o = s.option(form.Flag, 'bind_static', _('Bind to server identity (H-1)'),
			_('On by default; <strong>requires a real pinned key</strong>. Turn off only with a zero/TOFU key.'));
		o.default = '1';

		// ── Obfuscation ──
		s = m.section(form.NamedSection, 'main', 'qeli', _('Obfuscation'));
		s.addremove = false;

		o = s.option(form.ListValue, 'mode', _('Wire mode'),
			_('Must match the server. On low-end MIPS prefer fake-tls / obfs / plain; ' +
			  'reality-tls is heavy (double AEAD) — ARM only.'));
		o.value('fake-tls', 'fake-tls');
		o.value('reality-tls', 'reality-tls (REALITY)');
		o.value('obfs', 'obfs');
		o.value('plain', 'plain');
		o.default = 'fake-tls';
		o.validate = function(sectionId, value) {
			if (transport.formvalue(sectionId) === 'udp' && (value === 'plain' || value === 'reality-tls'))
				return _('This wire mode requires TCP. For UDP choose fake-tls or obfs.');
			return true;
		};

		o = s.option(form.Value, 'sni', _('SNI'), _('Front domain for fake-tls / reality-tls.'));
		o.depends('mode', 'fake-tls');
		o.depends('mode', 'reality-tls');
		o.placeholder = 'www.cloudflare.com';

		o = s.option(form.Value, 'reality_sid', _('REALITY short_id'));
		o.depends('mode', 'reality-tls');
		o.depends('mode', 'fake-tls');

		o = s.option(form.Value, '_runtime_obfs_key', _('obfs key'),
			_('Required for obfs; RAM-only unless persistent storage is explicitly enabled. Current state: %s. Leave empty to keep it unchanged.')
				.format(secretStatus.obfs_key ? _('configured') : _('missing')));
		o.depends('mode', 'obfs');
		o.password = true;
		o.rmempty = true;
		o.cfgvalue = function () { return ''; };
		o.validate = function (sectionId, value) { return validateSecretValue(value); };
		o.write = function (sectionId, value) { return setSecret('obfs_key', value); };
		o.remove = function () { return Promise.resolve(); };

		o = s.option(form.Button, '_clear_runtime_obfs_key', _('Clear volatile obfs key'));
		o.depends('mode', 'obfs');
		o.inputstyle = 'remove';
		o.onclick = function () { return clearSecret('obfs_key'); };

		o = s.option(form.ListValue, 'front', _('obfs fronting'));
		o.value('websocket', 'websocket (default)');
		o.value('none', 'none');
		o.depends('mode', 'obfs');

		o = s.option(form.Flag, 'quic', _('QUIC'), _('udp+quic profiles.'));
		o.depends('proto', 'udp');

		// ── Routing / DNS ──
		s = m.section(form.NamedSection, 'main', 'qeli', _('Routing & DNS'));
		s.addremove = false;

		o = s.option(form.Flag, 'gateway', _('Route the whole LAN (full-tunnel)'),
			_('Send all router/LAN traffic through the tunnel. Off = split-tunnel ' +
			  '(only the tunnel subnet + pushed routes). The firewall zone <code>qeli</code> applies IPv4/IPv6 masquerading.'));

		o = s.option(form.ListValue, 'ipv6', _('Inner IPv6 policy'),
			_('<code>auto</code> accepts IPv6 when the server and this router support it; ' +
			  '<code>required</code> fails closed without IPv6; <code>off</code> requests IPv4 only.'));
		o.value('auto', _('auto'));
		o.value('required', _('required'));
		o.value('off', _('off'));
		o.default = 'auto';

		o = s.option(form.ListValue, 'dns', _('DNS mode'),
			_('<code>off</code>/<code>system</code> leaves the router resolver alone; ' +
			  '<code>tunnel</code> installs the server-pushed or explicit resolver list.'));
		o.value('off', _('off (recommended on a router)'));
		o.value('system', _('system'));
		o.value('tunnel', _('tunnel'));
		o.default = 'off';

		o = s.option(form.DynamicList, 'dns_servers', _('Tunnel DNS servers'),
			_('Optional IPv4/IPv6 resolver literals. Empty uses the resolver pushed by the server.'));
		o.datatype = 'ipaddr';
		o.depends('dns', 'tunnel');

		o = s.option(form.Value, 'dev', _('TUN device'),
			_('Must use the reserved qeli* namespace; system interfaces such as br-lan and wan are rejected.'));
		o.default = 'qeli0';
		o.validate = function(section_id, value) {
			return /^qeli[A-Za-z0-9._-]{0,11}$/.test(value || '')
				? true : _('Use qeli or qeli* with safe characters, maximum 15 characters.');
		};

		o = s.option(form.Value, 'mtu', _('MTU'), _('0 = auto (server-pushed).'));
		o.datatype = 'uinteger';
		o.validate = function(section_id, value) {
			if (value === '' || value === '0') return true;
			var mtu = Number(value);
			return Number.isInteger(mtu) && mtu >= 576 && mtu <= 16602
				? true
				: _('MTU must be 0 (auto) or between 576 and 16602.');
		}; // mirrors config/server.rs MTU_MIN..=MTU_MAX

		o = s.option(form.Value, 'udp_payload_size', _('Outer UDP payload limit'),
			_('0 = automatic. A manual limit includes QUIC and obfuscation wrappers, excludes IP/UDP headers, and disables active probing. It is independent of the inner MTU.'));
		o.depends('proto', 'udp');
		o.datatype = 'uinteger';
		o.placeholder = '0';
		o.validate = function(section_id, value) {
			if (value === '' || value === '0') return true;
			var size = Number(value);
			return Number.isInteger(size) && size >= 548 && size <= 65507
				? true : _('UDP payload must be 0 (auto) or between 548 and 65507.');
		};
		o = s.option(form.Flag, 'mtu_probe', _('Automatic UDP path probing'),
			_('Used only with an automatic outer payload limit. Turning it off retains the conservative family budget.'));
		o.depends('proto', 'udp');
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'kill_switch', _('Kill-switch'),
			_('Firewall lock for host traffic and, in full-tunnel router mode, forwarded LAN traffic: block egress except the tunnel while connected or reconnecting.'));

		o = s.option(form.Flag, 'allow_ipv6_leak', _('Allow IPv6 WAN bypass'),
			_('Unsafe escape hatch used only when the negotiated tunnel has no IPv6. Off blocks native IPv6 in full-tunnel mode; on lets it bypass through WAN.'));

		o = s.option(form.Flag, 'allow_ipv4_leak', _('Allow IPv4 WAN bypass'),
			_('Unsafe escape hatch used only when the negotiated tunnel has no IPv4. Off blocks native IPv4 in full-tunnel mode; on lets it bypass through WAN.'));

		var peerCapabilities = status.peer_capabilities || {};
		if (peerCapabilities.direct === true) {
			o = s.option(form.Flag, 'peer_direct', _('Allow direct peer connections'));
			o.default = '0';

			if (peerCapabilities.idle === true) {
				o = s.option(form.Flag, 'peer_direct_idle', _('Keep direct connections while idle'),
					_('Enable idle renewal on both clients.'));
				o.depends('peer_direct', '1');
				o.default = '0';
				o.retain = true;
			}
		}

		o = s.option(form.ListValue, 'log_level', _('Log level'));
		o.value('error'); o.value('warn'); o.value('info'); o.value('debug');
		o.default = 'info';

		o = s.option(form.ListValue, 'log_time_format', _('Log timestamp'),
			_('Timestamp the client puts in front of each line. Leave at "none" — syslog stamps every line already, so anything else is a second timestamp in logread.'));
		o.value('none', _('none — syslog stamps it'));
		o.value('datetime', _('2026-07-18 18:10:03.259 (local)'));
		o.value('rfc3339', _('2026-07-18T18:10:03.259Z (UTC)'));
		o.value('time', _('18:10:03.259 (no date)'));
		o.value('epoch', _('1782000603.259 (unix)'));
		o.default = 'none';

        s = m.section(form.NamedSection, 'main', 'qeli', _('Router integration'));
        s.addremove = false;
        o = s.option(form.ListValue, 'router_routing', _('Routing owner'),
            _('External keeps your scripts, mwan3/PBR or firmware policies. Client enables explicit per-network policies from the JSON below. Disable full-tunnel and core kill-switch before using it. The first activation rolls back after 120 seconds unless confirmed.'));
        o.value('external', _('External / manual scripts (default)'));
        o.value('client', _('Qeli client (experimental)'));
        o.default = 'external';
        o = s.option(form.ListValue, 'router_firewall', _('Scoped firewall owner'));
        o.value('external', _('External / manual scripts (default)'));
        o.value('client', _('Qeli client (experimental)'));
        o.default = 'external';
        o = s.option(form.TextValue, 'router_policy', _('Advanced router policy (JSON)'),
            _('Use qeli-client router discover and router example to select actual Linux devices, WAN probes, source subnets and all server IPs. This does not create Wi-Fi networks, alter administrative access or replace your DNS service. VPN-only requires the managed firewall. Forwarding offload must be disabled first.'));
        o.rows = 14;
        o.default = '{}';
        o.validate = function(section, value) {
            try { var p = JSON.parse(value || '{}'); return p && typeof p === 'object' && !Array.isArray(p) ? true : _('Expected a JSON object.'); }
            catch (e) { return _('Invalid JSON.'); }
        };
        o = s.option(form.Flag, 'retain_secrets', _('Retain credentials across reboot'),
            _('Opt in to root-only persistent files in /etc/qeli/secrets. Apply this choice first, then enter the password/key again. Off keeps existing RAM-only behavior; it does not erase previously retained files. Use the documented forget_retained_secrets command to delete them.'));
        o.default = '0';
        o = s.option(form.Button, '_confirm_router_policy', _('Confirm router policy'),
            _('Use only after checking a fresh management connection. Otherwise the independent watchdog restores the previous policy.'));
        o.onclick = function() {
            return callQeliConfirmPolicy().then(function(ok) {
                if (!ok) throw new Error(_('No current provisional policy could be confirmed.'));
                ui.addNotification(null, E('p', _('Router policy confirmed.')), 'info');
            });
        };
        o = s.option(form.Button, '_forget_retained_secrets', _('Delete retained credentials'),
            _('Deletes persistent password/key files. Existing RAM values and the running session remain until explicitly cleared/restarted.'));
        o.inputstyle = 'remove';
        o.onclick = function() {
            return callQeliForgetRetained().then(function(ok) {
                if (!ok) throw new Error(_('Could not delete retained credentials.'));
                ui.addNotification(null, E('p', _('Retained credentials deleted.')), 'info');
            });
        };
        return m.render();
	}
});
