/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * zmesh_agent_core.c — Controlled Router Micro-Agent Base & Dual-Mode
 *                      EasyMesh R2 + ZMesh-Ext v1 Protocol Engine
 *
 * Strictly zero dlopen, zero heap allocation, stack-frame safe (<= 1536 B).
 */
#include "zmesh_agent.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

static void agent_close_inherited_fds(void)
{
	int fd;

	for (fd = 3; fd < 64; ++fd)
		(void)close(fd);
}

static void read_first_line(const char *path, char *out, size_t out_sz)
{
	int fd;
	ssize_t n;
	size_t i;

	if (!out || out_sz == 0U)
		return;
	out[0] = '\0';
	if (!path)
		return;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return;
	n = read(fd, out, out_sz - 1U);
	(void)close(fd);
	if (n <= 0) {
		out[0] = '\0';
		return;
	}
	out[n] = '\0';
	for (i = 0U; out[i] != '\0'; ++i) {
		if (out[i] == '\r' || out[i] == '\n') {
			out[i] = '\0';
			break;
		}
	}
}

void zmesh_agent_init(struct zmesh_agent_ctx *ag,
		      const char *bridge, const char *work_dir)
{
	char sys_mac_path[96];
	char mac_str[32];
	uint8_t parsed_mac[6];

	if (!ag)
		return;
	memset(ag, 0, sizeof(*ag));
	zmesh_read_os_version(ag->fw_ver, sizeof(ag->fw_ver));
	ag->al_mac[0] = 0x02U;
	ag->al_mac[1] = 0x5AU;
	ag->al_mac[2] = 0x4DU;
	ag->al_mac[3] = 0xAAU;
	ag->al_mac[4] = 0x00U;
	ag->al_mac[5] = 0x01U;
	ag->proto_mode = ZMESH_PROTO_MODE_EASYMESH_STD;
	ag->boot_ms = zmesh_mono_ms();
	(void)snprintf(ag->lan_bridge, sizeof(ag->lan_bridge), "%s",
		       (bridge && bridge[0]) ? bridge : "br-lan");
	(void)snprintf(ag->work_dir, sizeof(ag->work_dir), "%s",
		       (work_dir && work_dir[0]) ? work_dir : "/tmp/zmesh-agent");

	/* FG-QWRT-013: Read real bridge MAC on Linux routers to avoid multi-node AL-MAC collision */
	(void)snprintf(sys_mac_path, sizeof(sys_mac_path),
		       "/sys/class/net/%s/address", ag->lan_bridge);
	read_first_line(sys_mac_path, mac_str, sizeof(mac_str));
	if (zmesh_parse_mac(mac_str, parsed_mac) && !zmesh_mac_is_zero(parsed_mac))
		memcpy(ag->al_mac, parsed_mac, 6U);

	read_first_line("/proc/sys/kernel/hostname", ag->dev_name, sizeof(ag->dev_name));
}

void zmesh_agent_set_psk(struct zmesh_agent_ctx *ag,
			 const uint8_t *psk, size_t psk_len)
{
	if (!ag)
		return;
	zmesh_wipe_secret(ag->ext_psk, sizeof(ag->ext_psk));
	ag->ext_psk_len = 0U;
	if (psk && psk_len > 0U) {
		if (psk_len > sizeof(ag->ext_psk))
			psk_len = sizeof(ag->ext_psk);
		memcpy(ag->ext_psk, psk, psk_len);
		ag->ext_psk_len = psk_len;
	}
}

zmesh_err_t zmesh_agent_register_backend(struct zmesh_agent_ctx *ag,
					 const struct zmesh_agent_backend_ops *ops)
{
	size_t i;

	if (!ag || !ops || !ops->id || !ops->id[0] || !ops->name)
		return ZMESH_ERR_INVAL;
	if (ag->backend_count >= ZMESH_AGENT_MAX_BACKENDS)
		return ZMESH_ERR_NOSPC;
	for (i = 0U; i < ag->backend_count; ++i) {
		if (strcmp(ag->backends[i]->id, ops->id) == 0)
			return ZMESH_ERR_EXIST;
	}
	ag->backends[ag->backend_count++] = ops;
	if (!ag->active_backend[0])
		(void)snprintf(ag->active_backend, sizeof(ag->active_backend), "%s", ops->id);
	return ZMESH_OK;
}

static bool is_qwrt_alias_id(const char *id)
{
	return (strcmp(id, "qwrt") == 0 ||
		strcmp(id, "qwrt-qcom") == 0 ||
		strcmp(id, "qwrt-mtk") == 0);
}

static bool is_openwrt_alias_id(const char *id)
{
	return (strcmp(id, "openwrt") == 0 ||
		strcmp(id, "generic") == 0 ||
		strcmp(id, "mac80211") == 0 ||
		strcmp(id, "zwrt") == 0);
}

const struct zmesh_agent_backend_ops *
zmesh_agent_find_backend(const struct zmesh_agent_ctx *ag, const char *id)
{
	size_t i;

	if (!ag || !id || !id[0])
		return NULL;
	for (i = 0U; i < ag->backend_count; ++i) {
		if (strcmp(ag->backends[i]->id, id) == 0)
			return ag->backends[i];
	}
	/* FG-QMESH-12: Seamlessly alias legacy qwrt-qcom / qwrt-mtk <-> unified qwrt */
	if (is_qwrt_alias_id(id)) {
		for (i = 0U; i < ag->backend_count; ++i) {
			if (is_qwrt_alias_id(ag->backends[i]->id))
				return ag->backends[i];
		}
	}
	/* Alias standard openwrt / generic / mac80211 <-> native OpenWrt backend */
	if (is_openwrt_alias_id(id)) {
		for (i = 0U; i < ag->backend_count; ++i) {
			if (is_openwrt_alias_id(ag->backends[i]->id))
				return ag->backends[i];
		}
	}
	return NULL;
}

zmesh_err_t zmesh_agent_select_backend(struct zmesh_agent_ctx *ag, const char *id)
{
	const struct zmesh_agent_backend_ops *ops;

	if (!ag || !id || !id[0])
		return ZMESH_ERR_INVAL;
	ops = zmesh_agent_find_backend(ag, id);
	if (!ops)
		return ZMESH_ERR_NOENT;
	(void)snprintf(ag->active_backend, sizeof(ag->active_backend), "%s", ops->id);
	return ZMESH_OK;
}

static const struct zmesh_agent_backend_ops *active_ops(const struct zmesh_agent_ctx *ag)
{
	if (!ag || !ag->active_backend[0])
		return NULL;
	return zmesh_agent_find_backend(ag, ag->active_backend);
}

zmesh_err_t zmesh_agent_refresh_telemetry(struct zmesh_agent_ctx *ag)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc = ZMESH_ERR_UNSUPPORTED;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops)
		return ZMESH_ERR_UNSUPPORTED;

	if (ops->probe_radios) {
		size_t rcnt = 0U;
		rc = ops->probe_radios(ag->radios, ZMESH_MAX_RADIOS, &rcnt,
				       ag->vendor, sizeof(ag->vendor),
				       ag->model, sizeof(ag->model));
		if (rc == ZMESH_OK)
			ag->radio_count = rcnt;
	} else if (ops->probe_radio) {
		memset(&ag->radios[0], 0, sizeof(ag->radios[0]));
		rc = ops->probe_radio(&ag->radios[0]);
		if (rc == ZMESH_OK) {
			if (zmesh_mac_is_zero(ag->radios[0].ruid)) {
				memcpy(ag->radios[0].ruid, ag->al_mac, 6U);
				ag->radios[0].ruid[5] ^= 0x10U;
			}
			if (zmesh_mac_is_zero(ag->radios[0].bssid))
				memcpy(ag->radios[0].bssid, ag->radios[0].ruid, 6U);
			ag->radio_count = 1U;
		}
	}

	if (ops->collect_stas) {
		size_t scnt = 0U;
		if (ops->collect_stas(ag->stas, ZMESH_MAX_AGENT_STAS, &scnt) == ZMESH_OK)
			ag->sta_count = scnt;
	}
	if (ops->probe_ports) {
		size_t pcnt = 0U;
		if (ops->probe_ports(ag->ports, ZMESH_MAX_PORTS, &pcnt) == ZMESH_OK)
			ag->port_count = pcnt;
	}
	return rc;
}

zmesh_err_t zmesh_agent_probe_radio(struct zmesh_agent_ctx *ag,
				    struct zmesh_radio_ir *out)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag || !out)
		return ZMESH_ERR_INVAL;
	if (!ops || (!ops->probe_radio && !ops->probe_radios))
		return ZMESH_ERR_UNSUPPORTED;
	rc = zmesh_agent_refresh_telemetry(ag);
	if (rc == ZMESH_OK && ag->radio_count > 0U) {
		*out = ag->radios[0];
		return ZMESH_OK;
	}
	if (ops->probe_radio)
		return ops->probe_radio(out);
	return rc;
}

zmesh_err_t zmesh_agent_preempt(struct zmesh_agent_ctx *ag, bool restore,
				char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->preempt) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "preempt no-op");
		return ZMESH_OK;
	}
	return ops->preempt(restore, log_buf, log_sz);
}

static void run_uci_argv(const char *a1, const char *a2, const char *a3)
{
	pid_t pid;
	int st;

	pid = fork();
	if (pid < 0)
		return;
	if (pid == 0) {
		if (a3)
			execlp("uci", "uci", a1, a2, a3, (char *)NULL);
		else if (a2)
			execlp("uci", "uci", a1, a2, (char *)NULL);
		else
			execlp("uci", "uci", a1, (char *)NULL);
		_exit(127);
	}
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
}

/*
 * Write the delivered controller profile back into uci zmesh.global so
 * LuCI (which reads uci) shows the real agent SSID / onboard state and
 * the next role switch does not resurrect stale pre-onboarding values.
 */
static void sync_global_uci(const struct zmesh_agent_ctx *ag,
			    const struct zmesh_intent_ir *intent)
{
	const char *dry = getenv("ZMESH_DRY_RUN");
	char kv[160], mac_s[18];
	uint8_t bm;

	if (!ag || !intent || !intent->ssid[0])
		return;
	if (dry && strcmp(dry, "1") == 0)
		return;
	if (access("/etc/config/zmesh", F_OK) != 0 || access("/sbin/uci", X_OK) != 0)
		return;
	bm = intent->band_mask;
	if (bm == 0U || (bm & 0x01U) != 0U) {
		(void)snprintf(kv, sizeof(kv), "zmesh.global.ssid=%s", intent->ssid);
		run_uci_argv("set", kv, NULL);
	}
	if (bm == 0U || (bm & 0x06U) != 0U) {
		(void)snprintf(kv, sizeof(kv), "zmesh.global.ssid_5g=%s", intent->ssid);
		run_uci_argv("set", kv, NULL);
	}
	if ((bm & 0x04U) != 0U) {
		(void)snprintf(kv, sizeof(kv), "zmesh.global.ssid_5gh=%s", intent->ssid);
		run_uci_argv("set", kv, NULL);
	}
	run_uci_argv("set", "zmesh.global.onboard_state=configured", NULL);
	if (!zmesh_mac_is_zero(ag->controller_mac)) {
		zmesh_format_mac(ag->controller_mac, mac_s);
		(void)snprintf(kv, sizeof(kv), "zmesh.global.controller_id=%s", mac_s);
		run_uci_argv("set", kv, NULL);
	}
	run_uci_argv("commit", "zmesh", NULL);
}

zmesh_err_t zmesh_agent_apply_intent(struct zmesh_agent_ctx *ag,
				     const struct zmesh_intent_ir *intent,
				     char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag || !intent)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->apply_intent) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "no backend module registered");
		return ZMESH_ERR_UNSUPPORTED;
	}
	rc = ops->apply_intent(intent, log_buf, log_sz);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	if (rc == ZMESH_OK) {
		ag->intents_applied++;
		ag->configured = true;
		ag->controller_new = false;
		ag->config_due = false;
		sync_global_uci(ag, intent);
		(void)zmesh_agent_refresh_telemetry(ag);
		if (ag->rx_nr_count > 0U)
			(void)zmesh_agent_sync_neighbors(ag, ag->rx_nr_entries,
							 ag->rx_nr_count, NULL, 0U);
	}
	return rc;
}

zmesh_err_t zmesh_agent_confirm_2pc(struct zmesh_agent_ctx *ag, uint32_t tx_id,
				    char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc = ZMESH_OK;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (ops && ops->confirm_2pc)
		rc = ops->confirm_2pc(tx_id, log_buf, log_sz);
	if (rc == ZMESH_OK) {
		ag->pending_2pc_armed = false;
		ag->commits_run++;
		if (log_buf && log_sz > 0U && log_buf[0])
			(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	}
	return rc;
}

static void resolve_roam_ifname(struct zmesh_agent_ctx *ag,
				struct zmesh_roam_req_ir *req)
{
	size_t i;

	if (!ag || !req || req->ifname[0] != '\0')
		return;
	if (!zmesh_mac_is_zero(req->src_bssid)) {
		for (i = 0U; i < ag->radio_count; ++i) {
			if ((memcmp(ag->radios[i].bssid, req->src_bssid, 6U) == 0 ||
			     memcmp(ag->radios[i].ruid, req->src_bssid, 6U) == 0) &&
			    ag->radios[i].ifname[0] != '\0') {
				(void)snprintf(req->ifname, sizeof(req->ifname), "%s",
					       ag->radios[i].ifname);
				return;
			}
		}
	}
	for (i = 0U; i < ag->sta_count; ++i) {
		if (memcmp(ag->stas[i].mac, req->sta_mac, 6U) == 0 &&
		    ag->stas[i].ifname[0] != '\0') {
			(void)snprintf(req->ifname, sizeof(req->ifname), "%s",
				       ag->stas[i].ifname);
			return;
		}
	}
}

zmesh_err_t zmesh_agent_dispatch_btm(struct zmesh_agent_ctx *ag,
				     const struct zmesh_roam_req_ir *req,
				     char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	struct zmesh_roam_req_ir resolved;
	zmesh_err_t rc;

	if (!ag || !req)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->send_btm) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "no backend module registered");
		return ZMESH_ERR_UNSUPPORTED;
	}
	if (ag->radio_count == 0U)
		(void)zmesh_agent_refresh_telemetry(ag);
	resolved = *req;
	resolve_roam_ifname(ag, &resolved);
	rc = ops->send_btm(&resolved, log_buf, log_sz);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	if (rc == ZMESH_OK)
		ag->btms_dispatched++;
	return rc;
}

zmesh_err_t zmesh_agent_flush_sta(struct zmesh_agent_ctx *ag,
				  const uint8_t sta_mac[6], const char *old_ifname,
				  char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);

	if (!ag || !sta_mac)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->flush_sta)
		return ZMESH_ERR_UNSUPPORTED;
	return ops->flush_sta(sta_mac, old_ifname, log_buf, log_sz);
}

zmesh_err_t zmesh_agent_sync_neighbors(struct zmesh_agent_ctx *ag,
				       const struct zmesh_nr_entry_ir *entries,
				       size_t count, char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag || (count > 0U && !entries))
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->sync_neighbors)
		return ZMESH_ERR_UNSUPPORTED;
	rc = ops->sync_neighbors(entries, count, log_buf, log_sz);
	if (rc == ZMESH_OK) {
		ag->nr_syncs_applied++;
		if (log_buf && log_sz > 0U && log_buf[0])
			(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	}
	return rc;
}

zmesh_err_t zmesh_agent_apply_radio_cfg(struct zmesh_agent_ctx *ag,
					const struct zmesh_ext_radio_cfg_msg *cfg,
					char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag || !cfg)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->apply_radio_cfg) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz,
				       "radio_cfg: backend op missing");
		return ZMESH_ERR_UNSUPPORTED;
	}
	rc = ops->apply_radio_cfg(cfg, log_buf, log_sz);
	if (rc == ZMESH_OK)
		(void)zmesh_agent_refresh_telemetry(ag);
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	return rc;
}

zmesh_err_t zmesh_agent_rollback(struct zmesh_agent_ctx *ag, uint32_t tx_id,
				 char *log_buf, size_t log_sz)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	zmesh_err_t rc;

	if (!ag)
		return ZMESH_ERR_INVAL;
	if (!ops || !ops->rollback) {
		if (log_buf && log_sz > 0U)
			(void)snprintf(log_buf, log_sz, "no backend module registered");
		return ZMESH_ERR_UNSUPPORTED;
	}
	rc = ops->rollback(tx_id, log_buf, log_sz);
	ag->pending_2pc_armed = false;
	if (log_buf && log_sz > 0U && log_buf[0])
		(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
	if (rc == ZMESH_OK)
		ag->rollbacks_run++;
	return rc;
}

/*
 * Controller pin. The first AP-Autoconfig Response/Renew pins controller_mac
 * and the same messages from any other MAC are rejected while the pin is live.
 * Once the pinned controller has been silent for ZMESH_AGENT_CTRL_PIN_TIMEOUT_MS
 * the pin is stale: another controller may take it over with a Response/Renew,
 * and nothing else changes. controller_mac is kept, so the same controller
 * coming back can steer at once: any frame from it makes the pin live again.
 *
 * While the pin is stale the agent searches again (zmesh_agent_needs_search):
 * a controller sends its Renew only at start and on a sync, so the one of a
 * replacement that started before the timeout was rejected and is not
 * repeated. After a takeover it goes on until the new controller has sent a
 * config, since its WSC gate may refuse the M1 until a pairing window opens.
 *
 * The same controller coming back may have changed its config meanwhile, and
 * the M1 or M2 that follows a Renew may get lost: config_due keeps the Search
 * going until a config arrived, for ZMESH_AGENT_CONFIG_DUE_MS at most, so a
 * controller that hands out none is not asked forever. A config equal to the
 * running one changes nothing (the backends skip it).
 */
static bool pin_blocks(const struct zmesh_agent_ctx *ag, const uint8_t src_mac[6])
{
	return ag->controller_pinned && !ag->controller_pin_stale &&
	       memcmp(ag->controller_mac, src_mac, 6U) != 0;
}

static void pin_controller(struct zmesh_agent_ctx *ag, const uint8_t src_mac[6],
			   uint64_t now_ms)
{
	if (ag->controller_pinned && memcmp(ag->controller_mac, src_mac, 6U) != 0)
		ag->controller_new = true;
#ifndef ZMESH_NO_WSC
	if (memcmp(ag->controller_mac, src_mac, 6U) != 0) {
		ag->wsc_pending = 0U;
		zmesh_wsc_session_clear(&ag->wsc);
	}
#endif
	memcpy(ag->controller_mac, src_mac, 6U);
	ag->controller_pinned    = true;
	ag->controller_pin_stale = false;
	ag->controller_seen_ms   = now_ms;
}

static void set_config_due(struct zmesh_agent_ctx *ag, uint64_t now_ms)
{
	ag->config_due    = true;
	ag->config_due_ms = now_ms;
}

static void note_controller_alive(struct zmesh_agent_ctx *ag,
				  const uint8_t src_mac[6], uint64_t now_ms)
{
	if (ag->controller_pinned && memcmp(ag->controller_mac, src_mac, 6U) == 0) {
		if (ag->controller_pin_stale)
			set_config_due(ag, now_ms);
		ag->controller_pin_stale = false;
		ag->controller_seen_ms   = now_ms;
	}
}

void zmesh_agent_expire_controller_pin(struct zmesh_agent_ctx *ag)
{
	if (ag && ag->controller_pinned)
		ag->controller_pin_stale = true;
}

void zmesh_agent_release_controller(struct zmesh_agent_ctx *ag)
{
	if (!ag)
		return;
	zmesh_agent_expire_controller_pin(ag);
	/*
	 * The unit's own Wi-Fi comes back (an FTTR unbind also resets the names)
	 * while this process stays: a later rejoin has to ask for the config again.
	 */
	ag->configured = false;
}

bool zmesh_agent_needs_search(const struct zmesh_agent_ctx *ag)
{
	return ag && (!ag->configured || ag->controller_new || ag->config_due ||
		      (ag->controller_pinned && ag->controller_pin_stale));
}

/*
 * A Renew is answered with an M1 and sets config_due. A Search sent before the
 * M2 is here would bring a Response after it, and with that a second WSC run
 * for the same config.
 */
bool zmesh_agent_search_due(const struct zmesh_agent_ctx *ag, uint64_t now_ms)
{
	return zmesh_agent_needs_search(ag) && now_ms >= ag->wsc_inflight_until_ms;
}

void zmesh_agent_tick(struct zmesh_agent_ctx *ag, uint64_t now_ms)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	size_t i;

	if (!ag)
		return;
	if (ag->controller_pinned && !ag->controller_pin_stale) {
		if (ag->controller_seen_ms == 0ULL)
			ag->controller_seen_ms = now_ms;
		else if (now_ms > ag->controller_seen_ms &&
			 now_ms - ag->controller_seen_ms >= ZMESH_AGENT_CTRL_PIN_TIMEOUT_MS)
			zmesh_agent_expire_controller_pin(ag);
	}
	if (ag->config_due && now_ms > ag->config_due_ms &&
	    now_ms - ag->config_due_ms >= ZMESH_AGENT_CONFIG_DUE_MS)
		ag->config_due = false;
	/* Auto-expire 0x8016 temporary deny-ACL entries (FG-MIR-029 <= 30s safety) */
	for (i = 0U; i < ZMESH_AGENT_MAX_ACL_BLOCKS; ++i) {
		struct zmesh_acl_block_slot *s = &ag->acl_blocks[i];
		if (!s->active)
			continue;
		if (now_ms >= s->expire_ms) {
			if (ops && ops->assoc_ctrl)
				(void)ops->assoc_ctrl(s->sta_mac, s->ifname, false, NULL, 0U);
			s->active = false;
		}
	}
}

/* ---------------- Dual-Mode Protocol Engine ---------------- */

static const char *agent_led_root(void)
{
	const char *env = getenv("ZMESH_AGENT_LED_DIR");
	return (env && env[0]) ? env : "/sys/class/leds";
}

static bool agent_str_ci_contains(const char *hay, const char *needle)
{
	size_t nlen;
	if (!hay || !needle)
		return false;
	nlen = strlen(needle);
	for (; *hay; ++hay) {
		size_t i = 0U;
		while (i < nlen && hay[i]) {
			unsigned char a = (unsigned char)hay[i];
			unsigned char b = (unsigned char)needle[i];
			if (a >= 'A' && a <= 'Z')
				a = (unsigned char)(a + ('a' - 'A'));
			if (b >= 'A' && b <= 'Z')
				b = (unsigned char)(b + ('a' - 'A'));
			if (a != b)
				break;
			i++;
		}
		if (i == nlen)
			return true;
	}
	return false;
}

static bool agent_led_is_fault_color(const char *nm)
{
	if (!nm)
		return false;
	if (agent_str_ci_contains(nm, ":yellow") ||
	    agent_str_ci_contains(nm, "_yellow") ||
	    agent_str_ci_contains(nm, ":amber") ||
	    agent_str_ci_contains(nm, "_amber") ||
	    agent_str_ci_contains(nm, ":orange") ||
	    agent_str_ci_contains(nm, "_orange") ||
	    agent_str_ci_contains(nm, ":red") ||
	    agent_str_ci_contains(nm, "_red"))
		return true;
	if (strncasecmp(nm, "yellow:", 7U) == 0 ||
	    strncasecmp(nm, "amber:", 6U) == 0 ||
	    strncasecmp(nm, "orange:", 7U) == 0 ||
	    strncasecmp(nm, "red:", 4U) == 0)
		return true;
	return false;
}

static bool agent_led_name_exempt(const char *nm)
{
	if (!nm)
		return true;
	if (strstr(nm, "los"))
		return true;
	if (strncmp(nm, "red:", 4U) == 0)
		return true;
	return false;
}

static bool agent_panel_leds_state(bool *has_leds_out)
{
	const char *root = agent_led_root();
	DIR *d = opendir(root);
	struct dirent *de;
	bool found = false, any_on = false;

	if (has_leds_out)
		*has_leds_out = false;
	if (!d)
		return false;
	while ((de = readdir(d)) != NULL) {
		char path[224], buf[24];
		FILE *fp;
		if (de->d_name[0] == '.' || agent_led_name_exempt(de->d_name))
			continue;
		(void)snprintf(path, sizeof(path), "%.140s/%.60s/brightness",
			       root, de->d_name);
		fp = fopen(path, "r");
		if (!fp)
			continue;
		found = true;
		if (fgets(buf, sizeof(buf), fp) && atoi(buf) > 0)
			any_on = true;
		(void)fclose(fp);
		if (any_on)
			break;
	}
	closedir(d);
	if (has_leds_out)
		*has_leds_out = found;
	return any_on;
}

static bool agent_has_panel_leds(void)
{
	bool has_leds = false;
	(void)agent_panel_leds_state(&has_leds);
	return has_leds;
}

static bool agent_has_fw_upgrade(void)
{
	if (access("/sbin/sysupgrade", X_OK) != 0)
		return false;
	return access("/usr/bin/wget", X_OK) == 0 ||
	       access("/usr/bin/uclient-fetch", X_OK) == 0 ||
	       access("/usr/bin/curl", X_OK) == 0;
}

uint32_t zmesh_agent_local_ext_caps(const struct zmesh_agent_ctx *ag)
{
	uint32_t caps = ZMESH_EXT_CAP_EASYMESH_R2 |
			ZMESH_EXT_CAP_IR_DELTA |
			ZMESH_EXT_CAP_2PC_ROLLBACK |
			ZMESH_EXT_CAP_ROAM_STEER |
			ZMESH_EXT_CAP_MULTI_SSID_VLAN |
			ZMESH_EXT_CAP_UDP_FALLBACK |
			ZMESH_EXT_CAP_REBOOT;

	(void)ag;
	{
		bool has_leds = false;
		bool leds_on = agent_panel_leds_state(&has_leds);
		if (has_leds) {
			caps |= ZMESH_EXT_CAP_LED | ZMESH_EXT_CAP_LOCATE |
				ZMESH_EXT_CAP_LED_STATE_VALID;
			if (leds_on)
				caps |= ZMESH_EXT_CAP_LED_STATE_ON;
		}
	}
	if (agent_has_fw_upgrade())
		caps |= ZMESH_EXT_CAP_FW_UPGRADE;
	{
		const struct zmesh_agent_backend_ops *ops = active_ops(ag);
		if (ops && ops->req_beacon)
			caps |= ZMESH_EXT_CAP_BEACON_REPORT;
		if (ops && ops->apply_fronthaul)
			caps |= ZMESH_EXT_CAP_FRONTHAUL_SYNC;
	}
#ifndef ZMESH_NO_WSC
	/* Each WSC TLV of an M2 is applied to the radios of its RF Bands */
	caps |= ZMESH_EXT_CAP_WSC_M1M2 | ZMESH_EXT_CAP_WSC_PER_BAND;
#endif
	return caps;
}

static void fill_local_ext_caps(const struct zmesh_agent_ctx *ag,
				struct zmesh_ext_caps_msg *out)
{
	memset(out, 0, sizeof(*out));
	out->caps_bitmap = zmesh_agent_local_ext_caps(ag);
	out->role        = (uint8_t)ZMESH_ROLE_AGENT;
	out->proto_mode  = (uint8_t)ag->proto_mode;
	(void)snprintf(out->backend_id, sizeof(out->backend_id), "%s",
		       ag->active_backend[0] ? ag->active_backend : "none");
	(void)snprintf(out->fw_ver, sizeof(out->fw_ver), "%s", ag->fw_ver);
}

static void fill_local_telemetry(const struct zmesh_agent_ctx *ag,
				 struct zmesh_ext_telemetry_msg *tel)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	size_t i;
	uint8_t min_rcpi = 220U;
	uint64_t now = zmesh_mono_ms();

	memset(tel, 0, sizeof(*tel));
	tel->radio_count = (uint8_t)ag->radio_count;
	tel->sta_count   = (uint8_t)ag->sta_count;
	tel->chan_util   = 10U;
	for (i = 0U; i < ag->sta_count; ++i) {
		if (ag->stas[i].rcpi > 0U && ag->stas[i].rcpi < min_rcpi)
			min_rcpi = ag->stas[i].rcpi;
	}
	tel->min_rcpi  = (int8_t)((ag->sta_count > 0U) ? (min_rcpi / 2U) : 0U);
	if (ops && ops->detect_backhaul) {
		tel->link_tier = (uint8_t)ops->detect_backhaul(
			ag->controller_pinned ? ag->controller_mac : NULL,
			NULL, 0U);
	} else {
		tel->link_tier = (uint8_t)ZMESH_LINK_WIRED;
	}
	tel->uptime_s  = (uint32_t)((now >= ag->boot_ms) ? ((now - ag->boot_ms) / 1000ULL) : 0ULL);
}

zmesh_err_t zmesh_agent_build_discovery(struct zmesh_agent_ctx *ag,
					uint8_t *out, size_t out_cap, size_t *out_len)
{
	struct zmesh_ext_caps_msg ext;
	zmesh_err_t rc;

	if (!ag || !out)
		return ZMESH_ERR_INVAL;
	fill_local_ext_caps(ag, &ext);
	rc = zmesh_1905_build_discovery(out, out_cap, out_len, ++ag->mid_seq,
					ag->al_mac, ag->al_mac, &ext);
	if (rc == ZMESH_OK)
		ag->tx_frames++;
	return rc;
}

zmesh_err_t zmesh_agent_build_autocfg_search(struct zmesh_agent_ctx *ag, uint8_t band,
					     uint8_t *out, size_t out_cap, size_t *out_len)
{
	struct zmesh_ext_caps_msg ext;
	zmesh_err_t rc;

	if (!ag || !out)
		return ZMESH_ERR_INVAL;
	fill_local_ext_caps(ag, &ext);
	rc = zmesh_1905_build_autocfg_search(out, out_cap, out_len, ++ag->mid_seq,
					     ag->al_mac, band, &ext);
	if (rc == ZMESH_OK)
		ag->tx_frames++;
	return rc;
}

static void check_peer_ext_upgrade(struct zmesh_agent_ctx *ag,
				   const struct zmesh_tlv_index *tlvs)
{
	const uint8_t *p;
	size_t plen = 0U;
	struct zmesh_ext_caps_msg peer_caps;

	p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_CAPS, NULL, &plen);
	if (!p || zmesh_ext_parse_caps(p, plen, &peer_caps) != ZMESH_OK)
		return;
	ag->controller_ext_caps = peer_caps.caps_bitmap;
	if (peer_caps.fw_ver[0])
		(void)snprintf(ag->controller_fw, sizeof(ag->controller_fw), "%s",
			       peer_caps.fw_ver);
	if ((peer_caps.caps_bitmap & ZMESH_EXT_CAP_CONTROLLER_READY) != 0U) {
		if (ag->proto_mode != ZMESH_PROTO_MODE_ZMESH_EXT) {
			ag->proto_mode = ZMESH_PROTO_MODE_ZMESH_EXT;
			ag->ext_upgrades++;
		}
	}
}

static void record_applied_intent(struct zmesh_agent_ctx *ag,
				  const struct zmesh_intent_ir *intent)
{
	size_t b;

	ag->current_intent = *intent;
	if (intent->band_mask == 0U) {
		for (b = 0U; b < 3U; ++b)
			ag->band_intent_valid[b] = false;
		return;
	}
	for (b = 0U; b < 3U; ++b) {
		if ((intent->band_mask & (uint8_t)(1U << b)) != 0U) {
			ag->band_intents[b] = *intent;
			ag->band_intents[b].band_mask = (uint8_t)(1U << b);
			ag->band_intent_valid[b] = true;
		}
	}
}

/* Apply one per-band credential block of a split-band EXT intent. Each
 * block becomes a band-scoped intent copy (band_mask = 1<<band_bit) so
 * backends only touch the matching radio and the 2.4 GHz SSID/PSK never
 * overwrites the 5 GHz configuration. noinline keeps the extra IR copy
 * out of handle_ext_vendor_cmd's stack frame. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static zmesh_err_t apply_ext_band_intent(struct zmesh_agent_ctx *ag,
					 const struct zmesh_intent_ir *intent,
					 uint8_t block_idx,
					 char *log_buf, size_t log_sz)
{
	struct zmesh_intent_ir band_intent = *intent;
	const struct zmesh_intent_band_cred *bc = &intent->band_creds[block_idx];

	if (bc->band_bit > 2U)
		return ZMESH_ERR_INVAL;
	band_intent.band_mask    = (uint8_t)(1U << bc->band_bit);
	band_intent.akm_mask     = bc->akm_mask ? bc->akm_mask : intent->akm_mask;
	(void)snprintf(band_intent.ssid, sizeof(band_intent.ssid),
		       "%s", bc->ssid);
	(void)snprintf(band_intent.passphrase, sizeof(band_intent.passphrase),
		       "%s", bc->passphrase);
	band_intent.n_band_creds = 0U;
	(void)record_applied_intent(ag, &band_intent);
	return zmesh_agent_apply_intent(ag, &band_intent, log_buf, log_sz);
}


static bool agent_read_str_file(const char *path, char *out, size_t out_sz)
{
	FILE *fp;
	size_t n;

	if (!out || out_sz == 0U)
		return false;
	out[0] = '\0';
	fp = fopen(path, "r");
	if (!fp)
		return false;
	if (!fgets(out, (int)out_sz, fp)) {
		fclose(fp);
		out[0] = '\0';
		return false;
	}
	fclose(fp);
	n = strlen(out);
	while (n > 0U && (out[n - 1U] == '\n' || out[n - 1U] == '\r'))
		out[--n] = '\0';
	return true;
}

static void agent_write_str_file(const char *path, const char *val)
{
	FILE *fp = fopen(path, "w");
	if (!fp)
		return;
	if (val)
		(void)fputs(val, fp);
	fclose(fp);
}

static void agent_led_trigger_active(const char *name, char *out, size_t out_sz)
{
	char path[192], buf[192];
	char *lb, *rb;

	if (!out || out_sz == 0U)
		return;
	out[0] = '\0';
	(void)snprintf(path, sizeof(path), "%.120s/%.60s/trigger", agent_led_root(), name);
	if (!agent_read_str_file(path, buf, sizeof(buf)))
		return;
	lb = strchr(buf, '[');
	rb = lb ? strchr(lb, ']') : NULL;
	if (lb && rb && rb > lb + 1) {
		size_t n = (size_t)(rb - lb - 1);
		if (n >= out_sz)
			n = out_sz - 1U;
		memcpy(out, lb + 1, n);
		out[n] = '\0';
	} else {
		(void)snprintf(out, out_sz, "%.*s", (int)(out_sz - 1U), buf);
	}
}

static bool agent_led_attr_skip(const char *nm)
{
	if (!nm)
		return true;
	return strcmp(nm, "brightness") == 0 ||
	       strcmp(nm, "trigger") == 0 ||
	       strcmp(nm, "max_brightness") == 0 ||
	       strcmp(nm, "uevent") == 0 ||
	       strcmp(nm, "device") == 0 ||
	       strcmp(nm, "subsystem") == 0 ||
	       strcmp(nm, "power") == 0;
}

static void agent_led_snapshot_attr(FILE *fp, const char *led,
				    const char *rel, const char *path, int depth)
{
	char val[64], *vp;
	DIR *sd;
	struct dirent *se;

	if (depth > 2 || access(path, W_OK) != 0)
		return;
	if (agent_read_str_file(path, val, sizeof(val))) {
		if (!val[0])
			return;
		for (vp = val; *vp; ++vp) {
			if (*vp == '\t' || *vp == '\n' || *vp == '\r')
				*vp = ' ';
		}
		fprintf(fp, "A\t%s\t%s\t%s\n", led, rel, val);
		return;
	}
	/* Trigger attribute directory (e.g. usbport's ports/<port> files). */
	sd = opendir(path);
	if (!sd)
		return;
	while ((se = readdir(sd)) != NULL) {
		char cpath[256], crel[96];

		if (se->d_name[0] == '.')
			continue;
		(void)snprintf(cpath, sizeof(cpath), "%.160s/%.60s", path, se->d_name);
		(void)snprintf(crel, sizeof(crel), "%.60s/%.31s", rel, se->d_name);
		agent_led_snapshot_attr(fp, led, crel, cpath, depth + 1);
	}
	closedir(sd);
}

/*
 * Snapshot the complete per-LED state before turning panel LEDs off:
 *   L <led> <active-trigger> <brightness>
 *   A <led> <trigger-attribute> <value>
 * Trigger attributes (netdev device_name/link/tx/rx/interval, usbport ports,
 * etc.) are required to re-activate the original trigger correctly; writing
 * only the trigger name would leave the LED stuck at trigger=none and make
 * every LED light up on restore.
 */
static void agent_led_snapshot_capture(const char *snap)
{
	const char *root = agent_led_root();
	DIR *d;
	struct dirent *de;
	FILE *fp;

	if (access(snap, F_OK) == 0)
		return;
	fp = fopen(snap, "w");
	if (!fp)
		return;
	d = opendir(root);
	if (d) {
		while ((de = readdir(d)) != NULL) {
			char lpath[224], ldir[224], trig[64], bright[32];
			DIR *ad;
			struct dirent *ae;

			if (de->d_name[0] == '.' || agent_led_name_exempt(de->d_name))
				continue;
			(void)snprintf(lpath, sizeof(lpath),
				       "%.140s/%.60s/brightness", root, de->d_name);
			if (access(lpath, F_OK) != 0)
				continue;
			agent_led_trigger_active(de->d_name, trig, sizeof(trig));
			if (!agent_read_str_file(lpath, bright, sizeof(bright)))
				(void)snprintf(bright, sizeof(bright), "0");
			fprintf(fp, "L\t%s\t%s\t%s\n", de->d_name,
				trig[0] ? trig : "none", bright);

			(void)snprintf(ldir, sizeof(ldir), "%.140s/%.60s", root, de->d_name);
			ad = opendir(ldir);
			if (!ad)
				continue;
			while ((ae = readdir(ad)) != NULL) {
				char apath[288];

				if (ae->d_name[0] == '.' || agent_led_attr_skip(ae->d_name))
					continue;
				(void)snprintf(apath, sizeof(apath), "%.210s/%.60s",
					       ldir, ae->d_name);
				agent_led_snapshot_attr(fp, de->d_name, ae->d_name,
							apath, 0);
			}
			closedir(ad);
		}
		closedir(d);
	}
	fclose(fp);
}

static void agent_led_apply_all(bool on)
{
	const char *root = agent_led_root();
	DIR *d;
	struct dirent *de;
	bool has_normal = false;

	if (on) {
		d = opendir(root);
		if (d) {
			while ((de = readdir(d)) != NULL) {
				char path[224];
				if (de->d_name[0] == '.' ||
				    agent_led_name_exempt(de->d_name) ||
				    agent_led_is_fault_color(de->d_name))
					continue;
				(void)snprintf(path, sizeof(path),
					       "%.140s/%.60s/brightness",
					       root, de->d_name);
				if (access(path, F_OK) == 0) {
					has_normal = true;
					break;
				}
			}
			closedir(d);
		}
	}

	d = opendir(root);
	if (!d)
		return;
	while ((de = readdir(d)) != NULL) {
		char path[224], mb[32];
		bool force_off = false;
		if (de->d_name[0] == '.' || agent_led_name_exempt(de->d_name))
			continue;
		(void)snprintf(path, sizeof(path), "%.140s/%.60s/brightness",
			       root, de->d_name);
		if (access(path, F_OK) != 0)
			continue;
		/* Avoid lighting mutually exclusive fault/yellow LEDs (e.g. MiWiFi) */
		if (on && has_normal && agent_led_is_fault_color(de->d_name))
			force_off = true;
		(void)snprintf(path, sizeof(path),
			       "%.140s/%.60s/max_brightness", root, de->d_name);
		if (!agent_read_str_file(path, mb, sizeof(mb)) || !mb[0])
			(void)snprintf(mb, sizeof(mb), "1");
		(void)snprintf(path, sizeof(path), "%.140s/%.60s/trigger",
			       root, de->d_name);
		agent_write_str_file(path, "none");
		(void)snprintf(path, sizeof(path), "%.140s/%.60s/brightness",
			       root, de->d_name);
		agent_write_str_file(path, (on && !force_off) ? mb : "0");
	}
	closedir(d);
}

static bool agent_led_restore_pass(const char *snap, char tag, bool only_devname)
{
	const char *root = agent_led_root();
	FILE *fp = fopen(snap, "r");
	char line[256];

	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp)) {
		char name[64], key[64], val[64], path[256];
		int n;

		if (tag == 'L')
			n = sscanf(line, "L\t%63[^\t]\t%63[^\t]\t%63[^\n]",
				   name, key, val);
		else
			n = sscanf(line, "A\t%63[^\t]\t%63[^\t]\t%63[^\n]",
				   name, key, val);
		if (n != 3)
			continue;
		if (tag == 'L') {
			/* key = trigger, val = brightness */
			if (strcmp(key, "none") != 0) {
				(void)snprintf(path, sizeof(path),
					       "%.120s/%.60s/trigger", root, name);
				agent_write_str_file(path, key);
			}
		} else {
			bool is_devname = (strcmp(key, "device_name") == 0);

			if (only_devname != is_devname)
				continue;
			(void)snprintf(path, sizeof(path),
				       "%.120s/%.60s/%.60s", root, name, key);
			agent_write_str_file(path, val);
		}
	}
	fclose(fp);
	return true;
}

static void agent_led_restore_brightness(const char *snap)
{
	const char *root = agent_led_root();
	FILE *fp = fopen(snap, "r");
	char line[256];

	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		char name[64], trig[64], bright[64], path[256];

		if (sscanf(line, "L\t%63[^\t]\t%63[^\t]\t%63[^\n]",
			   name, trig, bright) != 3)
			continue;
		(void)snprintf(path, sizeof(path),
			       "%.120s/%.60s/brightness", root, name);
		agent_write_str_file(path, bright);
	}
	fclose(fp);
}

static void agent_led_restore_snapshot(const char *snap)
{
	/*
	 * All triggers are currently "none" (apply_all/off or locate child).
	 * Restore brightness first (writing brightness while a netdev trigger is
	 * active resets the trigger to none on some kernels), then activate the
	 * original triggers, then restore trigger attrs (device_name first, then
	 * link/tx/rx/ports/...). Do not write brightness again afterwards.
	 */
	agent_led_restore_brightness(snap);
	(void)agent_led_restore_pass(snap, 'L', false);
	(void)agent_led_restore_pass(snap, 'A', true);
	(void)agent_led_restore_pass(snap, 'A', false);
}

static void agent_led_locate_child(const char *snap, unsigned int secs)
{
	unsigned int cycles = secs * 4U;
	unsigned int i;
	bool on = true;

	agent_close_inherited_fds();
	setsid();
	if (cycles < 4U)
		cycles = 4U;
	for (i = 0U; i < cycles; ++i) {
		agent_led_apply_all(on);
		on = !on;
		usleep(250000U);
	}
	agent_led_restore_snapshot(snap);
	(void)unlink(snap);
	_exit(0);
}

static zmesh_err_t agent_led_ctrl(const struct zmesh_agent_ctx *ag, uint8_t mode,
				  uint16_t secs, char *log, size_t log_sz)
{
	char snap[128], lsnap[128], pidp[128], pidbuf[32];
	pid_t pid;

	if (!agent_has_panel_leds()) {
		if (log && log_sz)
			(void)snprintf(log, log_sz, "led: no panel leds");
		return ZMESH_ERR_UNSUPPORTED;
	}
	(void)snprintf(snap, sizeof(snap), "%s/led-snap", ag->work_dir);
	(void)snprintf(lsnap, sizeof(lsnap), "%s/led-locate.snap", ag->work_dir);
	(void)snprintf(pidp, sizeof(pidp), "%s/led-locate.pid", ag->work_dir);
	if (agent_read_str_file(pidp, pidbuf, sizeof(pidbuf))) {
		pid_t old = (pid_t)strtol(pidbuf, NULL, 10);
		if (old > 1) {
			int st = 0;
			(void)kill(old, SIGTERM);
			(void)waitpid(old, &st, WNOHANG);
		}
		(void)unlink(pidp);
		(void)unlink(lsnap);
	}
	if (mode == 2U) {
		(void)unlink(lsnap);
		agent_led_snapshot_capture(lsnap);
		if (secs == 0U)
			secs = 8U;
		if (secs > 60U)
			secs = 60U;
		pid = fork();
		if (pid == 0)
			agent_led_locate_child(lsnap, secs);
		if (pid > 0) {
			char pb[24];
			(void)snprintf(pb, sizeof(pb), "%ld\n", (long)pid);
			agent_write_str_file(pidp, pb);
			if (log && log_sz)
				(void)snprintf(log, log_sz, "led: locate blink %us", (unsigned)secs);
			return ZMESH_OK;
		}
		return ZMESH_ERR_IO;
	}
	if (mode == 1U) {
		if (access(snap, F_OK) == 0) {
			agent_led_restore_snapshot(snap);
			(void)unlink(snap);
		} else {
			agent_led_apply_all(true);
		}
	} else {
		agent_led_snapshot_capture(snap);
		agent_led_apply_all(false);
	}
	if (log && log_sz)
		(void)snprintf(log, log_sz, "led: %s", (mode == 1U) ? "on" : "off");
	return ZMESH_OK;
}

static int agent_run_exec_wait(char *const argv[])
{
	pid_t pid;
	int st;

	pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > 2)
				(void)close(fd);
		}
		agent_close_inherited_fds();
		execvp(argv[0], argv);
		_exit(127);
	}
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	if (WIFEXITED(st))
		return WEXITSTATUS(st);
	return 1;
}

static void agent_reboot_node(uint8_t delay_sec)
{
	pid_t pid;

	sync();
	pid = fork();
	if (pid != 0)
		return;
	agent_close_inherited_fds();
	setsid();
	sleep(delay_sec ? delay_sec : 1U);
	if (access("/sbin/reboot", X_OK) == 0)
		execl("/sbin/reboot", "reboot", (char *)NULL);
	execl("/bin/busybox", "busybox", "reboot", (char *)NULL);
	_exit(127);
}

static bool agent_sha256_file(const char *path, uint8_t out[32])
{
	struct zmesh_hash256_state hs;
	uint8_t buf[512];
	FILE *fp;
	size_t n;

	fp = fopen(path, "rb");
	if (!fp)
		return false;
	zmesh_hash256_reset(&hs);
	while ((n = fread(buf, 1U, sizeof(buf), fp)) > 0U)
		zmesh_hash256_feed(&hs, buf, n);
	fclose(fp);
	zmesh_hash256_finish(&hs, out);
	return true;
}

static void agent_fw_set_state(struct zmesh_agent_ctx *ag, uint8_t stage,
			       uint8_t err, const char *msg)
{
	ag->upgrade_stage = stage;
	ag->upgrade_err = err;
	ag->upgrade_stage_ms = zmesh_mono_ms();
	(void)snprintf(ag->upgrade_msg, sizeof(ag->upgrade_msg), "%s",
		       msg ? msg : "");
}

static bool agent_url_safe_http(const char *url)
{
	size_t i;

	if (!url || strncmp(url, "http://", 7U) != 0 || url[7] == '\0')
		return false;
	for (i = 0U; url[i] != '\0'; ++i) {
		unsigned char c = (unsigned char)url[i];
		if (c <= 0x20U || c >= 0x7FU)
			return false;
	}
	return true;
}

static bool agent_fw_upgrade_start(struct zmesh_agent_ctx *ag, uint8_t keep_cfg,
				   uint32_t size, const uint8_t sha[32],
				   const char *url)
{
	char dst[160];
	struct stat st;
	struct statvfs vfs;
	uint8_t digest[32];
	uint64_t now_ms = zmesh_mono_ms();
	int rc;

	if (ag->upgrade_stage == 3U &&
	    now_ms >= ag->upgrade_stage_ms &&
	    now_ms - ag->upgrade_stage_ms < 180000ULL)
		return false;
	if (size < 65536U || size > 100663296U || !agent_url_safe_http(url)) {
		agent_fw_set_state(ag, 4U, 3U, "invalid upgrade parameters");
		return true;
	}
	if (statvfs(ag->work_dir, &vfs) == 0) {
		uint64_t avail = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
		if (avail < (uint64_t)size + 1048576ULL) {
			agent_fw_set_state(ag, 4U, 2U, "insufficient tmpfs space");
			return true;
		}
	}
	(void)snprintf(dst, sizeof(dst), "%s/fw.bin", ag->work_dir);
	(void)unlink(dst);
	agent_fw_set_state(ag, 1U, 0U, "downloading firmware");
	if (access("/usr/bin/wget", X_OK) == 0) {
		char *av[8] = { "/usr/bin/wget", "-T", "30", "-q", "-O", dst,
				(char *)url, NULL };
		rc = agent_run_exec_wait(av);
	} else if (access("/usr/bin/uclient-fetch", X_OK) == 0) {
		char *av[9] = { "/usr/bin/uclient-fetch", "-T", "30", "-q", "-O", dst,
				(char *)url, NULL };
		rc = agent_run_exec_wait(av);
	} else {
		char *av[11] = { "/usr/bin/curl", "-fsSL", "--connect-timeout", "15",
				 "--max-time", "120", "-o", dst, (char *)url, NULL };
		rc = agent_run_exec_wait(av);
	}
	if (rc != 0 || stat(dst, &st) != 0 || st.st_size < 0 ||
	    (uint32_t)st.st_size != size) {
		(void)unlink(dst);
		agent_fw_set_state(ag, 4U, (rc != 0) ? 2U : 3U,
				   (rc != 0) ? "download failed" : "size mismatch");
		return true;
	}
	agent_fw_set_state(ag, 2U, 0U, "verifying firmware");
	if (!agent_sha256_file(dst, digest) || memcmp(digest, sha, 32U) != 0) {
		(void)unlink(dst);
		agent_fw_set_state(ag, 4U, 4U, "sha256 mismatch");
		return true;
	}
	{
		char *tav[4] = { "/sbin/sysupgrade", "-T", dst, NULL };
		rc = agent_run_exec_wait(tav);
	}
	if (rc != 0) {
		(void)unlink(dst);
		agent_fw_set_state(ag, 4U, 5U, "sysupgrade -T rejected image");
		return true;
	}
	agent_fw_set_state(ag, 3U, 0U, "flashing firmware");
	{
		pid_t pid = fork();
		if (pid == 0) {
			agent_close_inherited_fds();
			setsid();
			sleep(2);
			if (keep_cfg)
				execl("/sbin/sysupgrade", "sysupgrade", dst, (char *)NULL);
			else
				execl("/sbin/sysupgrade", "sysupgrade", "-n", dst, (char *)NULL);
			_exit(127);
		}
		if (pid < 0)
			agent_fw_set_state(ag, 4U, 6U, "failed to spawn sysupgrade");
	}
	return true;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static int handle_node_cmd(struct zmesh_agent_ctx *ag, const uint8_t src_mac[6],
			   const struct zmesh_cmdu_hdr *hdr,
			   const struct zmesh_tlv_index *tlvs,
			   uint8_t *reply_buf, size_t reply_cap, size_t *reply_len)
{
	const uint8_t *p;
	size_t plen = 0U;
	char log_buf[96];

	if (!ag || !tlvs || !hdr)
		return 0;
	p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_LED_CTRL, NULL, &plen);
	if (p) {
		uint8_t mode = 0U;
		uint16_t secs = 0U;
		zmesh_err_t rc;
		if (!ag->controller_pinned ||
		    memcmp(src_mac, ag->controller_mac, 6U) != 0)
			return -1;
		log_buf[0] = '\0';
		if (zmesh_ext_parse_led_ctrl(p, plen, &mode, &secs))
			rc = agent_led_ctrl(ag, mode, secs, log_buf, sizeof(log_buf));
		else
			rc = ZMESH_ERR_INVAL;
		if (log_buf[0])
			(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
		if (rc == ZMESH_ERR_INVAL)
			return -2;
		if (reply_buf && reply_cap >= 32U &&
		    zmesh_1905_build_ack(reply_buf, reply_cap, reply_len, hdr->mid) == ZMESH_OK)
			ag->tx_frames++;
		return 1;
	}
	p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_NODE_REBOOT, NULL, &plen);
	if (p) {
		uint8_t delay = 1U;
		if (!ag->controller_pinned ||
		    memcmp(src_mac, ag->controller_mac, 6U) != 0)
			return -1;
		(void)zmesh_ext_parse_node_reboot(p, plen, &delay);
		(void)snprintf(ag->last_log, sizeof(ag->last_log),
			       "node reboot in %us", (unsigned)(delay ? delay : 1U));
		if (reply_buf && reply_cap >= 32U &&
		    zmesh_1905_build_ack(reply_buf, reply_cap, reply_len, hdr->mid) == ZMESH_OK)
			ag->tx_frames++;
		agent_reboot_node(delay);
		return 1;
	}
	p = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_FW_UPGRADE, NULL, &plen);
	if (p) {
		uint8_t keep = 1U, stage, err;
		uint32_t size = 0U;
		uint8_t sha[32];
		char url[192] = "";
		const char *reply_msg;
		if (!ag->controller_pinned ||
		    memcmp(src_mac, ag->controller_mac, 6U) != 0)
			return -1;
		if (zmesh_ext_parse_fw_upgrade(p, plen, &keep, &size, sha,
					       url, sizeof(url)) != ZMESH_OK) {
			agent_fw_set_state(ag, 4U, 3U, "invalid fw upgrade payload");
			stage = ag->upgrade_stage;
			err = ag->upgrade_err;
			reply_msg = ag->upgrade_msg;
		} else if (!agent_fw_upgrade_start(ag, keep, size, sha, url)) {
			stage = 4U;
			err = 7U;
			reply_msg = "upgrade already in progress";
		} else {
			stage = ag->upgrade_stage;
			err = ag->upgrade_err;
			reply_msg = ag->upgrade_msg;
		}
		(void)snprintf(ag->last_log, sizeof(ag->last_log),
			       "fw upgrade stage=%u err=%u %s",
			       (unsigned)stage, (unsigned)err, reply_msg);
		if (reply_buf && reply_cap >= 128U) {
			struct zmesh_cmdu_writer w;
			zmesh_cmdu_init(&w, reply_buf, reply_cap,
					ZMESH_CMDU_VENDOR_SPECIFIC, hdr->mid,
					ZMESH_1905_FLAG_LAST_FRAG);
			(void)zmesh_ext_put_fw_status(&w, stage, err,
						      reply_msg, 0U);
			if (zmesh_cmdu_finish(&w, reply_len) == ZMESH_OK)
				ag->tx_frames++;
		}
		return 1;
	}
	return 0;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static zmesh_err_t handle_ext_vendor_cmd(struct zmesh_agent_ctx *ag,
					 const uint8_t src_mac[6],
					 const uint8_t *cmdu, size_t cmdu_len,
					 const struct zmesh_cmdu_hdr *hdr,
					 const struct zmesh_tlv_index *tlvs,
					 uint8_t *reply_buf, size_t reply_cap,
					 size_t *reply_len)
{
	const uint8_t *p_int, *p_2pc, *p_roam, *p_rej;
	size_t int_len = 0U, tpc_len = 0U, roam_len = 0U, rej_len = 0U;
	struct zmesh_intent_ir intent;
	struct zmesh_ext_2pc_msg tpc;
	struct zmesh_roam_req_ir roam;
	bool has_2pc = false;
	char log_buf[128];

	/* Controller refused our WSC M1: surface the reason in status.json
	 * and last_log so the user knows to open pairing on the controller. */
	p_rej = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_WSC_REJECT, NULL, &rej_len);
	if (p_rej && rej_len >= 2U) {
		if (!ag->controller_pinned ||
		    memcmp(src_mac, ag->controller_mac, 6U) == 0) {
			const char *rs = (p_rej[0] == 1U) ? "pairing_closed" :
					 ((p_rej[0] == 2U) ? "no_profile" : "rejected");
			ag->pairing_required = (p_rej[0] == 1U);
			(void)snprintf(ag->last_reject, sizeof(ag->last_reject), "%s", rs);
			(void)snprintf(ag->last_log, sizeof(ag->last_log),
				       "controller rejected WSC M1: %s%s (open pairing on controller)",
				       rs, p_rej[1] ? ", wps_gate_1905=1" : "");
		}
		return ZMESH_OK;
	}

	if (ag->ext_psk_len > 0U) {
		uint32_t new_seq = 0U;
		zmesh_err_t vrc = zmesh_ext_verify_cmdu(cmdu, cmdu_len, tlvs,
							ag->ext_psk, ag->ext_psk_len,
							ag->last_ext_seq, &new_seq);
		if (vrc != ZMESH_OK)
			return vrc;
		ag->last_ext_seq = new_seq;
		note_controller_alive(ag, src_mac, zmesh_mono_ms());
	} else if (ag->controller_pinned &&
		   memcmp(src_mac, ag->controller_mac, 6U) != 0) {
		return ZMESH_ERR_AUTH;
	}

	{
		int hrc = handle_node_cmd(ag, src_mac, hdr, tlvs,
					  reply_buf, reply_cap, reply_len);
		if (hrc == -2)
			return ZMESH_ERR_INVAL;
		if (hrc < 0)
			return ZMESH_ERR_AUTH;
		if (hrc > 0)
			return ZMESH_OK;
	}

	/* QWRT-037: Parse optional co-bundled EXT_2PC_CTRL before EXT_INTENT_DELTA */
	p_2pc = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_2PC_CTRL, NULL, &tpc_len);
	if (p_2pc && zmesh_ext_parse_2pc(p_2pc, tpc_len, &tpc) == ZMESH_OK)
		has_2pc = true;

	p_int = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_INTENT_DELTA, NULL, &int_len);
	if (p_int && zmesh_ext_parse_intent(p_int, int_len, &intent) == ZMESH_OK) {
		zmesh_err_t arc;
		struct zmesh_cmdu_writer w;
		struct zmesh_ext_2pc_msg ack;
		const uint8_t *p_ft;
		size_t ft_len = 0U;
		struct zmesh_ext_ft_config_msg ftc;

		p_ft = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_FT_CONFIG, NULL, &ft_len);
		if (p_ft && zmesh_ext_parse_ft_config(p_ft, ft_len, &ftc) == ZMESH_OK) {
			intent.roam_11r = ftc.enable;
			intent.mdid     = ftc.mdid;
		} else if (intent.mdid == 0U) {
			intent.mdid = 0x5878U;
		}

		if (has_2pc && tpc.phase == ZMESH_2PC_PREPARE) {
			ag->pending_2pc_armed    = true;
			ag->pending_tx_id        = intent.tx_id;
			ag->pending_deadline_sec = tpc.deadline_sec ? tpc.deadline_sec : 45U;
			ag->pending_armed_ms     = zmesh_mono_ms();
		}

		log_buf[0] = '\0';
		if (intent.n_band_creds > 0U) {
			/* Split-band intent: apply each per-band credential
			 * block only to its own radio so a band-specific
			 * 5 GHz SSID/PSK is not smeared over 2.4 GHz (and
			 * vice versa). */
			uint8_t b;

			arc = ZMESH_OK;
			for (b = 0U; b < intent.n_band_creds; ++b) {
				zmesh_err_t barc = apply_ext_band_intent(ag, &intent, b,
									log_buf, sizeof(log_buf));
				if (barc != ZMESH_OK)
					arc = barc;
			}
		} else {
			record_applied_intent(ag, &intent);
			arc = zmesh_agent_apply_intent(ag, &intent, log_buf, sizeof(log_buf));
		}
		if (arc != ZMESH_OK)
			ag->pending_2pc_armed = false;

		memset(&ack, 0, sizeof(ack));
		ack.tx_id        = intent.tx_id;
		ack.phase        = (arc == ZMESH_OK) ? ZMESH_2PC_ACK : ZMESH_2PC_NACK;
		ack.err_code     = (arc == ZMESH_OK) ? 0U : 1U;
		ack.deadline_sec = ag->pending_deadline_sec;
		if (reply_buf && reply_cap >= 64U) {
			zmesh_cmdu_init(&w, reply_buf, reply_cap, ZMESH_CMDU_VENDOR_SPECIFIC,
					hdr->mid, ZMESH_1905_FLAG_LAST_FRAG);
			(void)zmesh_ext_put_2pc(&w, &ack, 0U);
			if (zmesh_cmdu_finish(&w, reply_len) == ZMESH_OK)
				ag->tx_frames++;
		}
		return ZMESH_OK;
	}

	if (has_2pc) {
		log_buf[0] = '\0';
		if (tpc.phase == ZMESH_2PC_ROLLBACK)
			(void)zmesh_agent_rollback(ag, tpc.tx_id, log_buf, sizeof(log_buf));
		else if (tpc.phase == ZMESH_2PC_COMMIT)
			(void)zmesh_agent_confirm_2pc(ag, tpc.tx_id, log_buf, sizeof(log_buf));
		return ZMESH_OK;
	}

	{
		const uint8_t *p_rcfg;
		size_t rcfg_len = 0U;
		struct zmesh_ext_radio_cfg_msg rcfg;

		p_rcfg = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_RADIO_CFG, NULL,
					     &rcfg_len);
		if (p_rcfg && zmesh_ext_parse_radio_cfg(p_rcfg, rcfg_len, &rcfg) == ZMESH_OK) {
			log_buf[0] = '\0';
			(void)zmesh_agent_apply_radio_cfg(ag, &rcfg, log_buf,
							  sizeof(log_buf));
			return ZMESH_OK;
		}
	}

	{
		const uint8_t *p_fh;
		size_t fh_len = 0U;

		p_fh = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_FRONTHAUL_SYNC,
					  NULL, &fh_len);
		if (p_fh) {
			if (!ag->controller_pinned ||
			    memcmp(src_mac, ag->controller_mac, 6U) != 0)
				return ZMESH_ERR_AUTH;
			if (zmesh_ext_parse_fronthaul_sync(p_fh, fh_len,
							   &ag->fh_scratch) == ZMESH_OK) {
				const struct zmesh_agent_backend_ops *ops = active_ops(ag);
				log_buf[0] = '\0';
				if (ops && ops->apply_fronthaul) {
					zmesh_err_t frc = ops->apply_fronthaul(&ag->fh_scratch,
									       log_buf,
									       sizeof(log_buf));
					if (frc == ZMESH_OK)
						(void)zmesh_agent_refresh_telemetry(ag);
					if (log_buf[0])
						(void)snprintf(ag->last_log, sizeof(ag->last_log),
							       "%s", log_buf);
				}
				zmesh_wipe_secret(&ag->fh_scratch, sizeof(ag->fh_scratch));
				return ZMESH_OK;
			}
		}
	}

	p_roam = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_ROAM_STEER, NULL, &roam_len);
	if (p_roam && zmesh_ext_parse_roam(p_roam, roam_len, &roam) == ZMESH_OK) {
		log_buf[0] = '\0';
		(void)zmesh_agent_dispatch_btm(ag, &roam, log_buf, sizeof(log_buf));
		return ZMESH_OK;
	}

	{
		const uint8_t *p_bq;
		size_t bq_len = 0U;
		struct zmesh_beacon_req_ir breq;

		p_bq = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_BEACON_REQ, NULL, &bq_len);
		if (p_bq && zmesh_ext_parse_beacon_req(p_bq, bq_len, &breq) == ZMESH_OK) {
			const struct zmesh_agent_backend_ops *ops = active_ops(ag);
			struct zmesh_beacon_rep_ir brep;
			memset(&brep, 0, sizeof(brep));
			if (ops && ops->req_beacon) {
				log_buf[0] = '\0';
				(void)ops->req_beacon(&breq, &brep, log_buf, sizeof(log_buf));
				if (log_buf[0])
					(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
			}
			if (brep.count > 0U && reply_buf && reply_cap >= 128U && reply_len) {
				struct zmesh_cmdu_writer rw;
				zmesh_cmdu_init(&rw, reply_buf, reply_cap,
						ZMESH_CMDU_VENDOR_SPECIFIC,
						hdr->mid, ZMESH_1905_FLAG_LAST_FRAG);
				if (zmesh_ext_put_beacon_rep(&rw, &brep, 0U) == ZMESH_OK &&
				    zmesh_cmdu_finish(&rw, reply_len) == ZMESH_OK)
					ag->tx_frames++;
			}
			return ZMESH_OK;
		}
	}

	{
		const uint8_t *p_fl;
		size_t fl_len = 0U;
		struct zmesh_ext_roam_flush_msg fl;

		p_fl = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_ROAM_FLUSH, NULL, &fl_len);
		if (p_fl && zmesh_ext_parse_roam_flush(p_fl, fl_len, &fl) == ZMESH_OK) {
			bool self_is_new_owner = (!zmesh_mac_is_zero(fl.new_owner_al) &&
						  memcmp(fl.new_owner_al, ag->al_mac, 6U) == 0);
			size_t ri, si = 0U;

			if (ag->radio_count == 0U)
				(void)zmesh_agent_refresh_telemetry(ag);

			if (ag->radio_count > 0U) {
				for (ri = 0U; ri < ag->radio_count && ri < ZMESH_MAX_RADIOS; ++ri) {
					const struct zmesh_radio_ir *rd = &ag->radios[ri];
					if (!rd->ifname[0])
						continue;
					if (!zmesh_mac_is_zero(fl.new_bssid) &&
					    !zmesh_mac_is_zero(rd->bssid) &&
					    memcmp(rd->bssid, fl.new_bssid, 6U) == 0)
						continue;
					if (self_is_new_owner && zmesh_mac_is_zero(fl.new_bssid))
						continue;
					log_buf[0] = '\0';
					(void)zmesh_agent_flush_sta(ag, fl.sta_mac, rd->ifname,
								    log_buf, sizeof(log_buf));
				}
			} else if (!self_is_new_owner) {
				log_buf[0] = '\0';
				(void)zmesh_agent_flush_sta(ag, fl.sta_mac, NULL,
							    log_buf, sizeof(log_buf));
			}

			/* Purge stale local STA cache entry unless still on new_bssid here */
			while (si < ag->sta_count) {
				if (memcmp(ag->stas[si].mac, fl.sta_mac, 6U) == 0 &&
				    (!self_is_new_owner ||
				     (!zmesh_mac_is_zero(fl.new_bssid) &&
				      memcmp(ag->stas[si].bssid, fl.new_bssid, 6U) != 0))) {
					if (si + 1U < ag->sta_count) {
						memmove(&ag->stas[si], &ag->stas[si + 1U],
							(ag->sta_count - si - 1U) *
							sizeof(ag->stas[0]));
					}
					ag->sta_count--;
				} else {
					si++;
				}
			}
			if (log_buf[0])
				(void)snprintf(ag->last_log, sizeof(ag->last_log), "%s", log_buf);
			return ZMESH_OK;
		}
	}

	{
		const uint8_t *p_nr;
		size_t nr_len = 0U, nr_cnt = 0U;

		p_nr = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_NEIGHBOR_LIST, NULL, &nr_len);
		if (p_nr && zmesh_ext_parse_neighbor_list(p_nr, nr_len, ag->rx_nr_entries,
							  ZMESH_MAX_NR_ENTRIES,
							  &nr_cnt) == ZMESH_OK) {
			ag->rx_nr_count = nr_cnt;
			log_buf[0] = '\0';
			(void)zmesh_agent_sync_neighbors(ag, ag->rx_nr_entries, nr_cnt,
							 log_buf, sizeof(log_buf));
			return ZMESH_OK;
		}
	}

	{
		const uint8_t *p_ft;
		size_t ft_len = 0U;
		struct zmesh_ext_ft_config_msg ftc;

		p_ft = zmesh_ext_find_sub(tlvs, ZMESH_EXT_SUB_FT_CONFIG, NULL, &ft_len);
		if (p_ft && zmesh_ext_parse_ft_config(p_ft, ft_len, &ftc) == ZMESH_OK) {
			bool changed = (ag->current_intent.roam_11r != ftc.enable) ||
				       (ag->current_intent.mdid != ftc.mdid);
			bool has_per_band = false;
			size_t b;

			for (b = 0U; b < 3U; ++b) {
				if (!ag->band_intent_valid[b])
					continue;
				has_per_band = true;
				if (ag->band_intents[b].roam_11r != ftc.enable ||
				    ag->band_intents[b].mdid != ftc.mdid)
					changed = true;
			}
			if (ag->pending_2pc_armed) {
				char old_cbuf[64] = "";
				(void)zmesh_agent_confirm_2pc(ag, ag->pending_tx_id,
							      old_cbuf, sizeof(old_cbuf));
				ag->pending_2pc_armed = false;
			}
			ag->current_intent.roam_11r = ftc.enable;
			ag->current_intent.mdid     = ftc.mdid;
			for (b = 0U; b < 3U; ++b) {
				if (ag->band_intent_valid[b]) {
					ag->band_intents[b].roam_11r = ftc.enable;
					ag->band_intents[b].mdid     = ftc.mdid;
				}
			}
			if (changed && ag->configured && ag->current_intent.ssid[0]) {
				/* The names and keys applied here are the ones we had */
				bool was_new = ag->controller_new, was_due = ag->config_due;

				if (has_per_band) {
					for (b = 0U; b < 3U; ++b) {
						char cbuf[64] = "";
						if (!ag->band_intent_valid[b] ||
						    !ag->band_intents[b].ssid[0])
							continue;
						ag->band_intents[b].tx_id = ++ag->current_intent.tx_id;
						log_buf[0] = '\0';
						if (zmesh_agent_apply_intent(ag, &ag->band_intents[b],
									     log_buf, sizeof(log_buf)) == ZMESH_OK) {
							(void)zmesh_agent_confirm_2pc(ag, ag->band_intents[b].tx_id,
										      cbuf, sizeof(cbuf));
						}
					}
				} else {
					char cbuf[64] = "";
					ag->current_intent.tx_id++;
					log_buf[0] = '\0';
					if (zmesh_agent_apply_intent(ag, &ag->current_intent,
								     log_buf, sizeof(log_buf)) == ZMESH_OK) {
						/* Immediately disarm 2PC deadman on standalone FT toggle */
						(void)zmesh_agent_confirm_2pc(ag, ag->current_intent.tx_id,
									      cbuf, sizeof(cbuf));
					}
				}
				ag->controller_new = was_new;
				ag->config_due     = was_due;
			}
			return ZMESH_OK;
		}
	}

	return ZMESH_OK;
}

static void handle_assoc_ctrl_tlv(struct zmesh_agent_ctx *ag,
				  const struct zmesh_tlv_span *tlv)
{
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	char ifname[16] = "";
	uint8_t ctrl;
	uint16_t valid_sec;
	uint8_t nsta, k;
	size_t pos = 10U, i;
	uint64_t now_ms;

	if (!ag || !tlv || tlv->len < 16U)
		return;
	if (ag->radio_count == 0U)
		(void)zmesh_agent_refresh_telemetry(ag);

	for (i = 0U; i < ag->radio_count; ++i) {
		if (memcmp(ag->radios[i].bssid, tlv->val, 6U) == 0 ||
		    memcmp(ag->radios[i].ruid, tlv->val, 6U) == 0) {
			(void)snprintf(ifname, sizeof(ifname), "%s", ag->radios[i].ifname);
			break;
		}
	}
	ctrl = tlv->val[6]; /* 0x00=Block, 0x01=Unblock, 0x02=TimedBlock */
	valid_sec = (uint16_t)(((uint16_t)tlv->val[7] << 8) | tlv->val[8]);
	if (valid_sec == 0U || valid_sec > 30U)
		valid_sec = 30U;
	nsta = tlv->val[9];
	now_ms = zmesh_mono_ms();

	for (k = 0U; k < nsta && pos + 6U <= tlv->len; ++k, pos += 6U) {
		const uint8_t *smac = tlv->val + pos;
		bool block = (ctrl != 0x01U);

		if (ops && ops->assoc_ctrl)
			(void)ops->assoc_ctrl(smac, ifname, block, NULL, 0U);
		for (i = 0U; i < ZMESH_AGENT_MAX_ACL_BLOCKS; ++i) {
			struct zmesh_acl_block_slot *s = &ag->acl_blocks[i];
			if (s->active && memcmp(s->sta_mac, smac, 6U) == 0) {
				if (!block) {
					s->active = false;
				} else {
					s->expire_ms = now_ms + ((uint64_t)valid_sec * 1000ULL);
				}
				break;
			}
		}
		if (block) {
			for (i = 0U; i < ZMESH_AGENT_MAX_ACL_BLOCKS; ++i) {
				if (!ag->acl_blocks[i].active) {
					ag->acl_blocks[i].active = true;
					memcpy(ag->acl_blocks[i].sta_mac, smac, 6U);
					(void)snprintf(ag->acl_blocks[i].ifname,
						       sizeof(ag->acl_blocks[i].ifname),
						       "%s", ifname);
					ag->acl_blocks[i].expire_ms =
						now_ms + ((uint64_t)valid_sec * 1000ULL);
					break;
				}
			}
		}
	}
}

#ifndef ZMESH_NO_WSC
/* Keep only one live session. Rotate the next Search after a timeout so
 * that a fast response on the first band cannot starve other radios. */
static zmesh_err_t radio_m1(struct zmesh_agent_ctx *ag, const struct zmesh_tlv_index *tlvs,
			    struct zmesh_ext_caps_msg *ext, uint64_t now_ms,
			    uint8_t *out, size_t cap, size_t *len)
{
	const struct zmesh_tlv_span *fb = zmesh_tlv_find(tlvs, ZMESH_TLV_SUPPORTED_FREQ_BAND);
	size_t n, count = ag->radio_count;
	zmesh_err_t rc;

	if (count > ZMESH_MAX_RADIOS || (fb && fb->len != 1U))
		return ZMESH_ERR_PARSE;
	fill_local_ext_caps(ag, ext);
	zmesh_wsc_set_device_info(ag->vendor, ag->model, ag->gpon_sn);
	ag->wsc_selected = 0U;
	if (!ag->wsc_pending && count > 1U) {
		for (n = 0U; n < count; n++)
			if (!ag->radios[n].aux_iot && ag->radios[n].band <= 2U &&
			    !zmesh_mac_is_zero(ag->radios[n].ruid))
				ag->wsc_pending |= (uint8_t)(1U << n);
	}
	if (!count) {
		rc = zmesh_wsc_build_m1_cmdu(&ag->wsc, ag->al_mac, ag->al_mac,
					     ++ag->mid_seq, ext, out, cap, len);
	} else {
		for (n = 0U; n < count; n++) {
			size_t idx = (ag->wsc_next + n) % count;
			const struct zmesh_radio_ir *r = &ag->radios[idx];
			uint8_t wire = r->band == 2U ? ZMESH_1905_BAND_6G : r->band;

			if (r->aux_iot || r->band > 2U || zmesh_mac_is_zero(r->ruid) ||
			    (count > 1U && fb && fb->val[0] != wire))
				continue;
			if (ag->wsc_pending && !(ag->wsc_pending & (1U << idx)))
				continue;
			ag->wsc_selected = (uint8_t)(1U << idx);
			rc = zmesh_wsc_build_radio_m1(&ag->wsc, ag->al_mac, r,
						       ++ag->mid_seq, ext, out, cap, len);
			if (rc == ZMESH_OK)
				ag->wsc_next = (uint8_t)((idx + 1U) % count);
			break;
		}
		if (n == count)
			return ZMESH_OK;
	}
	if (rc == ZMESH_OK) {
		ag->wsc_used = 0U;
		ag->wsc_inflight_until_ms = now_ms + 5000ULL;
		ag->tx_frames++;
	}
	return rc;
}
#endif

#ifndef ZMESH_NO_WSC
/* Only buffer WSC from the pinned peer, in order, within one M1 window.
 * Keep TLV bytes intact: non-final fragments need not contain an EOM. */
static zmesh_err_t collect_wsc(struct zmesh_agent_ctx *ag, const uint8_t src[6],
			       const uint8_t **buf, size_t *len)
{
	const uint8_t *p = *buf;
	size_t n = *len;
	bool last = (p[7] & ZMESH_1905_FLAG_LAST_FRAG) != 0U;

	if (!p[6] && last)
		return ZMESH_OK;
	if (!ag->controller_pinned || memcmp(src, ag->controller_mac, 6U) ||
	    !ag->wsc.active || zmesh_mono_ms() >= ag->wsc_inflight_until_ms)
		return ZMESH_ERR_AUTH;
	if (!p[6]) {
		memcpy(ag->wsc_rx, p, 8U);
		ag->wsc_used = 8U;
		ag->wsc_fid = 0U;
	}
	if (!ag->wsc_used || p[6] != ag->wsc_fid || p[6] >= 16U ||
	    memcmp(p, ag->wsc_rx, 6U) || n <= 8U || n - 8U > sizeof(ag->wsc_rx) - ag->wsc_used) {
		ag->wsc_used = 0U;
		return ZMESH_ERR_PARSE;
	}
	memcpy(ag->wsc_rx + ag->wsc_used, p + 8U, n - 8U);
	ag->wsc_used += n - 8U;
	ag->wsc_fid++;
	if (!last) {
		*len = 0U;
		return ZMESH_OK;
	}
	ag->wsc_rx[7] = p[7];
	*buf = ag->wsc_rx;
	*len = ag->wsc_used;
	ag->wsc_used = 0U;
	/* A premature EOM could silently hide the remaining credentials. */
	for (size_t pos = 8U; pos + 3U <= *len; ) {
		size_t size = ((size_t)(*buf)[pos+1] << 8) | (*buf)[pos+2];
		if (!(*buf)[pos])
			return !size && pos + 3U == *len ? ZMESH_OK : ZMESH_ERR_PARSE;
		pos += 3U + size;
	}
	return ZMESH_ERR_PARSE;
}
#endif

zmesh_err_t zmesh_agent_handle_cmdu(struct zmesh_agent_ctx *ag,
				    const uint8_t src_mac[6],
				    const uint8_t *cmdu, size_t cmdu_len,
				    uint8_t *reply_buf, size_t reply_cap,
				    size_t *reply_len)
{
	struct zmesh_cmdu_hdr hdr;
	struct zmesh_tlv_index *tlvs;
	struct zmesh_ext_caps_msg ext;
	uint64_t now_ms;
	zmesh_err_t rc;

	if (reply_len)
		*reply_len = 0U;
	if (!ag || !src_mac || !cmdu || cmdu_len < ZMESH_1905_HDR_LEN)
		return ZMESH_ERR_INVAL;
	tlvs = &ag->rx_tlvs;
#ifndef ZMESH_NO_WSC
	if ((((unsigned)cmdu[2] << 8) | cmdu[3]) == ZMESH_CMDU_AP_AUTOCFG_WSC) {
		rc = collect_wsc(ag, src_mac, &cmdu, &cmdu_len);
		if (rc != ZMESH_OK || !cmdu_len)
			return rc;
	}
#endif

	rc = zmesh_cmdu_parse(cmdu, cmdu_len, &hdr, tlvs);
	if (rc != ZMESH_OK)
		return rc;

	now_ms = zmesh_mono_ms();
	ag->rx_frames++;
	/* With a pairing key, vendor frames count only once their HMAC is verified */
	if (hdr.msg_type != ZMESH_CMDU_VENDOR_SPECIFIC || ag->ext_psk_len == 0U)
		note_controller_alive(ag, src_mac, now_ms);
	check_peer_ext_upgrade(ag, tlvs);

	/*
	 * FG-MIR-039: Post-apply controller liveness survivorship auto-commits 2PC
	 * when paired with stock commercial EasyMesh / prplMesh controllers!
	 */
	if (ag->pending_2pc_armed && ag->controller_pinned &&
	    memcmp(src_mac, ag->controller_mac, 6U) == 0 &&
	    hdr.msg_type != ZMESH_CMDU_VENDOR_SPECIFIC &&
	    now_ms >= ag->pending_armed_ms + 3000ULL) {
		char cbuf[96];
		(void)zmesh_agent_confirm_2pc(ag, ag->pending_tx_id, cbuf, sizeof(cbuf));
	}

	if (hdr.msg_type == ZMESH_CMDU_TOPO_QUERY) {
		struct zmesh_ext_telemetry_msg tel;
		bool send_tel;

		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		fill_local_ext_caps(ag, &ext);
		fill_local_telemetry(ag, &tel);
		send_tel = (ag->proto_mode == ZMESH_PROTO_MODE_ZMESH_EXT);
		rc = zmesh_1905_build_topo_resp_full(reply_buf, reply_cap, reply_len,
						     hdr.mid, ag->al_mac,
						     ZMESH_MAP_SVC_AGENT,
						     ag->dev_name, ag->vendor, ag->model,
						     ag->radios, ag->radio_count,
						     ag->stas, ag->sta_count,
						     &ext, send_tel ? &tel : NULL);
		if (rc == ZMESH_OK && (ag->port_count > 0U || ag->gpon_sn[0] != '\0') && reply_len)
			(void)zmesh_1905_append_port_state(reply_buf, reply_cap, reply_len,
							   ag->ports, ag->port_count, ag->gpon_sn);
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_AP_AUTOCFG_RESP) {
		if (pin_blocks(ag, src_mac))
			return ZMESH_ERR_AUTH;
		pin_controller(ag, src_mac, now_ms);
#ifndef ZMESH_NO_WSC
		/* QWRT-038: 5s inflight guard prevents dual-band 0x0008 overwriting active DH keypair */
		if (now_ms < ag->wsc_inflight_until_ms)
			return ZMESH_OK;
		if (reply_buf && reply_cap >= 512U)
			return radio_m1(ag, tlvs, &ext, now_ms, reply_buf, reply_cap, reply_len);
#endif
		return ZMESH_OK;
	}

	/* QWRT-032: Handle 0x000A AP-Autoconfig Renew from Controller */
	if (hdr.msg_type == ZMESH_CMDU_AP_AUTOCFG_RENEW) {
		const struct zmesh_tlv_span *fb =
			zmesh_tlv_find(tlvs, ZMESH_TLV_SUPPORTED_FREQ_BAND);
		uint8_t band = (fb && fb->len >= 1U) ? fb->val[0] : ZMESH_1905_BAND_5G;

		/* Reject spoofed Renew from non-controller peers once pinned */
		if (pin_blocks(ag, src_mac))
			return ZMESH_ERR_AUTH;

		set_config_due(ag, now_ms);

		/* Debounce back-to-back Renews so in-flight WSC DH keypair is not overwritten */
		if (ag->controller_pinned &&
		    memcmp(ag->controller_mac, src_mac, 6U) == 0 &&
		    ag->wsc_inflight_until_ms > now_ms)
			return ZMESH_OK;

		pin_controller(ag, src_mac, now_ms);
		ag->wsc_inflight_until_ms = 0ULL;
#ifndef ZMESH_NO_WSC
		if (reply_buf && reply_cap >= 512U)
			return radio_m1(ag, tlvs, &ext, now_ms, reply_buf, reply_cap, reply_len);
#endif
		if (reply_buf && reply_cap >= 128U)
			return zmesh_agent_build_autocfg_search(ag, band, reply_buf,
								reply_cap, reply_len);
		return ZMESH_OK;
	}

#ifndef ZMESH_NO_WSC
	if (hdr.msg_type == ZMESH_CMDU_AP_AUTOCFG_WSC) {
		struct zmesh_intent_ir intent;
		char log_buf[128] = { 0 };
		size_t ti, applied = 0U, found = 0U, profiles = 0U;
		uint8_t bands = 0U;
		bool legacy = false;
		zmesh_err_t last_err = ZMESH_ERR_PARSE;
		bool was_due = ag->config_due, retry = false;
		uint8_t done = 0U;

		if (!ag->controller_pinned || memcmp(src_mac, ag->controller_mac, 6U) ||
		    !ag->wsc.active || now_ms >= ag->wsc_inflight_until_ms)
			return ZMESH_ERR_AUTH;

		for (ti = 0U; ti < tlvs->count; ++ti) {
			if (tlvs->items[ti].type != ZMESH_TLV_WSC)
				continue;
			found++;
			rc = zmesh_wsc_parse_m2_tlv(&ag->wsc,
						    tlvs->items[ti].val,
						    tlvs->items[ti].len,
						    &intent);
			if (rc == ZMESH_ERR_UNSUPPORTED)
				continue; /* Skip Multi-AP teardown / backhaul-only BSS */
			if (rc != ZMESH_OK) {
				zmesh_wipe_secret(ag->wsc_profiles, sizeof(ag->wsc_profiles));
				return rc;
			}
			if (ag->configured) {
				/* WSC M2 carries no 11r attribute; preserve known FT policy until 0x0B sync */
				intent.roam_11r = ag->current_intent.roam_11r;
				if (ag->current_intent.mdid != 0U)
					intent.mdid = ag->current_intent.mdid;
			}
			if (ag->wsc_pending && !intent.band_mask) {
				const struct zmesh_tlv_span *id = zmesh_tlv_find(tlvs, ZMESH_TLV_AP_RADIO_ID);
				size_t ri;
				/* Legacy registrars may use the controller address for all radios. */
				if (id && id->len == 6U && !memcmp(id->val, src_mac, 6U))
					legacy = true;
				for (ri = 0U; ri < ag->radio_count; ri++)
					if (ag->wsc_selected == (1U << ri) && id && id->len == 6U &&
					    !memcmp(id->val, ag->radios[ri].ruid, 6U))
						intent.band_mask = (uint8_t)(1U << ag->radios[ri].band);
				if (!legacy && !intent.band_mask) {
					zmesh_wipe_secret(ag->wsc_profiles, sizeof(ag->wsc_profiles));
					return ZMESH_ERR_PARSE;
				}
			}
			/* These backends have one fronthaul per band. Do not let a
			 * later SSID silently replace an earlier one on that band. */
			uint8_t mask = intent.band_mask ? intent.band_mask : 7U;
			if (profiles >= 3U || (bands & mask)) {
				zmesh_wipe_secret(ag->wsc_profiles, sizeof(ag->wsc_profiles));
				return ZMESH_ERR_INVAL;
			}
			bands |= mask;
			ag->wsc_profiles[profiles++] = intent;
		}
		for (ti = 0U; ti < profiles; ti++) {
			intent = ag->wsc_profiles[ti];
			log_buf[0] = 0;
			zmesh_wipe_secret(&ag->wsc_profiles[ti], sizeof(intent));
			intent.tx_id = (uint32_t)(ag->wsc_completed + 1U);
			ag->wsc_inflight_until_ms = 0ULL;
			ag->pending_2pc_armed = true;
			ag->pending_tx_id = intent.tx_id;
			ag->pending_deadline_sec = 45U;
			ag->pending_armed_ms = now_ms;
			rc = zmesh_agent_apply_intent(ag, &intent, log_buf, sizeof(log_buf));
			if (rc == ZMESH_OK) {
				size_t ri;
				record_applied_intent(ag, &intent);
				ag->wsc_completed++;
				applied++;
				for (ri = 0U; ri < ag->radio_count; ri++)
					if (ag->radios[ri].band <= 2U &&
					    (intent.band_mask & (1U << ag->radios[ri].band)))
						done |= (uint8_t)(1U << ri);
				/* WSC M2 has no 2PC_COMMIT phase from controller; disarm deadman immediately */
				char cbuf[64] = "";
				(void)zmesh_agent_confirm_2pc(ag, intent.tx_id, cbuf, sizeof(cbuf));
				ag->pending_2pc_armed = false;
			} else {
				last_err = rc;
				ag->pending_2pc_armed = false;
				/* No radio for it or not a valid config: the next M2 is no better */
				if (rc != ZMESH_ERR_NOENT && rc != ZMESH_ERR_INVAL &&
				    rc != ZMESH_ERR_UNSUPPORTED)
					retry = true;
			}
		}
		if (legacy && applied)
			ag->wsc_pending = 0U;
		ag->wsc_pending &= (uint8_t)~done;
		if (ag->wsc_pending && applied > 0U) {
			ag->configured = false;
			retry = true;
		}
		/* One band done does not make up for another one that failed */
		if (retry) {
			if (!was_due)
				ag->config_due_ms = now_ms;
			ag->config_due = true;
		}
		if (found == 0U)
			return ZMESH_ERR_PARSE;
		if (applied == 0U)
			return last_err;
		ag->pairing_required = false;
		ag->last_reject[0] = '\0';
		zmesh_wsc_session_clear(&ag->wsc);
		return ZMESH_OK;
	}
#endif

	if (hdr.msg_type == ZMESH_CMDU_AP_CAP_QUERY) {
		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		rc = zmesh_1905_build_ap_cap_report(reply_buf, reply_cap, reply_len,
						    hdr.mid, ag->radios, ag->radio_count);
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_CHAN_SEL_REQ) {
		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		rc = zmesh_1905_build_chan_sel_resp(reply_buf, reply_cap, reply_len,
						    hdr.mid, ag->radios, ag->radio_count);
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_AP_METRICS_QUERY) {
		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		rc = zmesh_1905_build_ap_metrics_resp(reply_buf, reply_cap, reply_len,
						      hdr.mid, ag->radios, ag->radio_count,
						      ag->stas, ag->sta_count);
		if (rc == ZMESH_OK &&
		    ag->proto_mode == ZMESH_PROTO_MODE_ZMESH_EXT &&
		    ag->sta_count > 0U)
			(void)zmesh_1905_append_sta_phy(reply_buf, reply_cap, reply_len,
							ag->stas, ag->sta_count);
		if (rc == ZMESH_OK)
			ag->tx_frames++;
		return rc;
	}

	if (hdr.msg_type == ZMESH_CMDU_ASSOC_STA_METRICS_Q) {
		/*
		 * Per-STA link metric query (0x800D): answer with 0x800E
		 * carrying one 0x96 TLV per matched STA (same 26-byte layout
		 * as zmesh_1905_build_ap_metrics_resp). TLV 0x95 selects a
		 * single STA; an absent or zero MAC answers for all STAs.
		 */
		const struct zmesh_tlv_span *qm = zmesh_tlv_find(tlvs,
								  ZMESH_TLV_STA_MAC_ADDR);
		struct zmesh_cmdu_writer w;
		size_t i;

		if (!reply_buf || reply_cap == 0U)
			return ZMESH_OK;
		(void)zmesh_agent_refresh_telemetry(ag);
		zmesh_cmdu_init(&w, reply_buf, reply_cap,
				ZMESH_CMDU_ASSOC_STA_METRICS_R, hdr.mid,
				ZMESH_1905_FLAG_LAST_FRAG);
		for (i = 0U; i < ag->sta_count &&
			     i < ZMESH_MAX_AGENT_STAS && !w.overflow; ++i) {
			const struct zmesh_sta_metric_ir *s = &ag->stas[i];
			uint8_t slm[26];

			if (qm && qm->len >= 6U && !zmesh_mac_is_zero(qm->val) &&
			    memcmp(qm->val, s->mac, 6U) != 0)
				continue;
			memset(slm, 0, sizeof(slm));
			memcpy(slm, s->mac, 6U);
			slm[6] = 1U;
			memcpy(slm + 7U, s->bssid, 6U);
			/* 50 ms measurement age (bytes 13..16, informational) */
			slm[16] = 50U;
			/* tx/rx rates as 4-byte BE32 at offsets 17 and 21 */
			slm[19] = (uint8_t)((s->tx_mbps >> 8) & 0xFFU);
			slm[20] = (uint8_t)(s->tx_mbps & 0xFFU);
			slm[23] = (uint8_t)((s->rx_mbps >> 8) & 0xFFU);
			slm[24] = (uint8_t)(s->rx_mbps & 0xFFU);
			slm[25] = s->rcpi ? s->rcpi : 120U;
			(void)zmesh_cmdu_put_tlv(&w, ZMESH_TLV_ASSOC_STA_LINK_METRIC,
						 slm, sizeof(slm));
		}
		if (zmesh_cmdu_finish(&w, reply_len) == ZMESH_OK) {
			if (ag->proto_mode == ZMESH_PROTO_MODE_ZMESH_EXT &&
			    ag->sta_count > 0U)
				(void)zmesh_1905_append_sta_phy(reply_buf, reply_cap, reply_len,
								ag->stas, ag->sta_count);
			ag->tx_frames++;
		}
		return ZMESH_OK;
	}

	if (hdr.msg_type == ZMESH_CMDU_CLIENT_STEER_REQ) {
		const struct zmesh_tlv_span *st = zmesh_tlv_find(tlvs, ZMESH_TLV_STEERING_REQ);
		struct zmesh_roam_req_ir roam;
		char log_buf[128];

		if (!ag->controller_pinned ||
		    memcmp(ag->controller_mac, src_mac, 6U) != 0)
			return ZMESH_ERR_AUTH;

		if (st && st->len >= 27U) {
			memset(&roam, 0, sizeof(roam));
			memcpy(roam.src_bssid, st->val, 6U);
			roam.steer_flags = ((st->val[6] & 0x40U) != 0U) ?
					   ZMESH_STEER_F_HARD : ZMESH_STEER_F_SOFT;
			roam.disassoc_timer = (uint16_t)(((uint16_t)st->val[9] << 8) | st->val[10]);
			memcpy(roam.sta_mac, st->val + 12, 6U);
			memcpy(roam.dst_bssid, st->val + 19, 6U);
			roam.dst_channel = st->val[26];
			(void)zmesh_agent_dispatch_btm(ag, &roam, log_buf, sizeof(log_buf));
		}
		if (reply_buf && reply_cap >= 32U) {
			if (zmesh_1905_build_ack(reply_buf, reply_cap, reply_len, hdr.mid) == ZMESH_OK)
				ag->tx_frames++;
		}
		return ZMESH_OK;
	}

	if (hdr.msg_type == ZMESH_CMDU_CLIENT_ASSOC_CTRL) {
		const struct zmesh_tlv_span *ac =
			zmesh_tlv_find(tlvs, ZMESH_TLV_CLIENT_ASSOC_CTRL);
		if (!ag->controller_pinned ||
		    memcmp(ag->controller_mac, src_mac, 6U) != 0)
			return ZMESH_ERR_AUTH;
		if (ac)
			handle_assoc_ctrl_tlv(ag, ac);
		if (reply_buf && reply_cap >= 32U) {
			if (zmesh_1905_build_ack(reply_buf, reply_cap, reply_len, hdr.mid) == ZMESH_OK)
				ag->tx_frames++;
		}
		return ZMESH_OK;
	}

	if (hdr.msg_type == ZMESH_CMDU_VENDOR_SPECIFIC) {
		return handle_ext_vendor_cmd(ag, src_mac, cmdu, cmdu_len, &hdr, tlvs,
					     reply_buf, reply_cap, reply_len);
	}

	return ZMESH_OK;
}

size_t zmesh_agent_list_backends_json(const struct zmesh_agent_ctx *ag,
				      char *out, size_t out_sz)
{
	size_t pos = 0U, i;
	int n;

	if (!ag || !out || out_sz == 0U)
		return 0U;
	n = snprintf(out, out_sz,
		     "{\"version\":\"%s\",\"static_only\":true,\"wsc_enabled\":%s,"
		     "\"proto_mode\":\"%s\",\"ext_caps\":\"0x%08x\","
		     "\"active_backend\":\"%s\",\"backends\":[",
		     ZMESH_VERSION_STR,
#ifdef ZMESH_NO_WSC
		     "false",
#else
		     "true",
#endif
		     (ag->proto_mode == ZMESH_PROTO_MODE_ZMESH_EXT) ? "zmesh_ext" : "easymesh_std",
		     (unsigned)zmesh_agent_local_ext_caps(ag),
		     ag->active_backend);
	if (n < 0 || (size_t)n >= out_sz)
		return 0U;
	pos = (size_t)n;

	for (i = 0U; i < ag->backend_count; ++i) {
		char esc[96];
		zmesh_json_escape(esc, sizeof(esc), ag->backends[i]->name);
		n = snprintf(out + pos, out_sz - pos,
			     "%s{\"id\":\"%s\",\"name\":\"%s\"}",
			     (i > 0U) ? "," : "", ag->backends[i]->id, esc);
		if (n < 0 || (size_t)n >= out_sz - pos)
			break;
		pos += (size_t)n;
	}
	if (pos + 3U < out_sz) {
		memcpy(out + pos, "]}", 3U);
		pos += 2U;
	}
	return pos;
}

size_t zmesh_agent_dump_status_json(const struct zmesh_agent_ctx *ag,
				    char *out, size_t out_sz)
{
	char al_s[18], ctrl_s[18], elog[192], emod[96], erej[64], eup[32];
	char efw[96], ecfw[96], eumsg[128];
	const struct zmesh_agent_backend_ops *ops = active_ops(ag);
	uint8_t bh_tier = ZMESH_LINK_WIRED;
	const char *ustage;
	size_t pos = 0U, i;
	int n;

	if (!ag || !out || out_sz < 64U)
		return 0U;
	zmesh_format_mac(ag->al_mac, al_s);
	zmesh_format_mac(ag->controller_mac, ctrl_s);
	zmesh_json_escape(elog, sizeof(elog), ag->last_log);
	zmesh_json_escape(emod, sizeof(emod), ag->model);
	zmesh_json_escape(erej, sizeof(erej), ag->last_reject);
	zmesh_json_escape(efw, sizeof(efw), ag->fw_ver);
	zmesh_json_escape(ecfw, sizeof(ecfw), ag->controller_fw);
	zmesh_json_escape(eumsg, sizeof(eumsg), ag->upgrade_msg);
	ustage = (ag->upgrade_stage == 1U) ? "downloading" :
		 (ag->upgrade_stage == 2U) ? "verifying" :
		 (ag->upgrade_stage == 3U) ? "flashing" :
		 (ag->upgrade_stage == 4U) ? "error" : "idle";
	eup[0] = '\0';
	if (ops && ops->detect_backhaul) {
		char up[16] = "";
		bh_tier = (uint8_t)ops->detect_backhaul(
			ag->controller_pinned ? ag->controller_mac : NULL,
			up, sizeof(up));
		zmesh_json_escape(eup, sizeof(eup), up);
	}

	n = snprintf(out, out_sz,
		     "{\"al_mac\":\"%s\",\"controller_mac\":\"%s\","
		     "\"controller_pinned\":%s,\"configured\":%s,"
		     "\"pairing_required\":%s,\"last_reject\":\"%s\","
		     "\"backhaul\":\"%s\",\"uplink_if\":\"%s\","
		     "\"fw_ver\":\"%s\",\"controller_fw\":\"%s\","
		     "\"upgrade_state\":\"%s\",\"upgrade_error\":\"%s\","
		     "\"upgrade_message\":\"%s\","
		     "\"proto_mode\":\"%s\",\"backend\":\"%s\",\"model\":\"%s\","
		     "\"pending_2pc\":%s,\"pending_tx_id\":%u,"
		     "\"rx_frames\":%llu,\"tx_frames\":%llu,\"wsc_completed\":%llu,"
		     "\"ext_upgrades\":%llu,\"intents_applied\":%llu,"
		     "\"btms_dispatched\":%llu,\"rollbacks_run\":%llu,"
		     "\"commits_run\":%llu,\"last_log\":\"%s\",\"radios\":[",
		     al_s, ctrl_s,
		     ag->controller_pinned ? "true" : "false",
		     ag->configured ? "true" : "false",
		     ag->pairing_required ? "true" : "false", erej,
		     (bh_tier == ZMESH_LINK_WIRED) ? "wired" : "wifi", eup,
		     efw, ecfw, ustage, ag->upgrade_err ? eumsg : "", eumsg,
		     (ag->proto_mode == ZMESH_PROTO_MODE_ZMESH_EXT) ? "zmesh_ext" : "easymesh_std",
		     ag->active_backend, emod,
		     ag->pending_2pc_armed ? "true" : "false",
		     (unsigned)ag->pending_tx_id,
		     (unsigned long long)ag->rx_frames,
		     (unsigned long long)ag->tx_frames,
		     (unsigned long long)ag->wsc_completed,
		     (unsigned long long)ag->ext_upgrades,
		     (unsigned long long)ag->intents_applied,
		     (unsigned long long)ag->btms_dispatched,
		     (unsigned long long)ag->rollbacks_run,
		     (unsigned long long)ag->commits_run, elog);
	if (n < 0 || (size_t)n >= out_sz - 16U)
		return 0U;
	pos = (size_t)n;

	for (i = 0U; i < ag->radio_count; ++i) {
		const struct zmesh_radio_ir *r = &ag->radios[i];
		char ruid_s[18], bssid_s[18], essid[72];

		zmesh_format_mac(r->ruid, ruid_s);
		zmesh_format_mac(r->bssid, bssid_s);
		zmesh_json_escape(essid, sizeof(essid), r->ssid);
		n = snprintf(out + pos, out_sz - pos,
			     "%s{\"phy\":\"%s\",\"ifname\":\"%s\",\"ruid\":\"%s\","
			     "\"bssid\":\"%s\",\"band\":%u,\"subband\":%u,"
			     "\"channel\":%u,\"bw_mhz\":%u,\"nss\":%u,\"ssid\":\"%s\"}",
			     (i > 0U) ? "," : "", r->phy_name, r->ifname,
			     ruid_s, bssid_s, (unsigned)r->band,
			     (unsigned)r->subband_mask, (unsigned)r->channel,
			     (unsigned)r->bw_mhz, (unsigned)r->max_nss, essid);
		if (n < 0 || (size_t)n >= out_sz - pos - 16U)
			break;
		pos += (size_t)n;
	}

	n = snprintf(out + pos, out_sz - pos, "],\"sta_count\":%zu}\n", ag->sta_count);
	if (n > 0 && (size_t)n < out_sz - pos)
		pos += (size_t)n;
	return pos;
}
