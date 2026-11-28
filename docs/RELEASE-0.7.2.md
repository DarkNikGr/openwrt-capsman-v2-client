# v0.7.2 — driver-only dynamic 5 GHz (hostapd `9999k` removed)

The v0.7.0/v0.7.1 dynamic 5 GHz fix needed two non-upstream pieces: an
mt76x02 patch and a hostapd no-ACK tolerance (`9999k`). v0.7.2 replaces the
hostapd workaround with the **driver-only** TX-ACK promotion. hostapd is no
longer patched for this case.

## What changed

* Added `patches/mt76/0002-mt76x02-inline-txack.patch` (on top of `0001`):
  the ACK promotion now decides from `hdr->addr2` (our TX address) instead of
  `info->control.vif`.
* Removed `patches/9999k-hostapd-external-rsn-noack-tolerance.patch` from the
  repo, the wpad patch series and the image.
* Removed the diagnostic module parameters `u2me_mask`, `mbss_idx_byte` and
  `dump_regs`; the final module exposes only `accept_any_bssid` and
  `force_ack_status`.
* `force_ack_status` (default on) promotes `ack_req=1, success=0` to
  `IEEE80211_TX_STAT_ACK` for unicast frames whose `addr2` is an AP vif
  outside the radio base prefix. Master, 2.4 GHz and station mode are
  untouched.

## Why the first driver-only attempt failed

`mt76x02_mac_fill_tx_status()` runs immediately before the promotion and
fills `info->status.*`, which is the **same union** as `info->control`. So
`info->control.vif` was garbage (not NULL), the `addr2` fallback never ran,
and zero promotions happened. The fix uses `hdr->addr2` directly; the status
fill cannot clobber the frame header.

## Hidden SSID fix

The manager encodes `hide-ssid=yes` as `0x6016` TLV `0x09` (one byte: 1
hidden, 0 visible). v0.7.0/v0.7.1 wrote `ignore_broadcast_ssid=0`
unconditionally, so `cap-hidden` was visible even though the manager had
`hide-ssid=yes`. v0.7.2 emits `ignore_broadcast_ssid=1` for the hidden row
on both bands and includes TLV `0x09` in `own_cfg_hash`, so a hide change
rebuilds the BSS.

Live: `cap-hidden` has `ignore_broadcast_ssid=1` on 2.4 GHz and 5 GHz, a host
`iw scan` returns **0** `cap-hidden` results, and a station configured with
the SSID (`scan_ssid=1`) still connects with `authorized: yes`.

## Live A/B (Xiaomi + RB1100AHx4 / RouterOS 7.25.1)

Fixed module + **pre-9999k wpad** (md5 `d0092a8e35b26509390e9907c449f71e`,
0 × `accepting for external RSN`), dynamic rule `28:...:83` + `2A:...:85/86/87`:

* 8 SSIDs, 4 per-VAP hostapds, `force_ack_status=Y`.
* Station on `2A:...:85`: Auth + Assoc + 4-way → `authorized: yes`,
  `authenticated: yes`.
* `dmesg`: `txstat ... on 2a:d1:27:1b:2d:85: hw ack_req=1 success=0 -> ACK`
  (4×).
* hostapd: `authenticated`, `associated`, `AP-STA-CONNECTED`,
  `authorized by external authenticator`; **zero** `did not acknowledge`.
* CAP: `0x2018` / `0x201c ret=0` / `0x201f ret=0` / PTK installed.
* Control `force_ack_status=0`: 0 `txstat`, `did not acknowledge` ×5, not
  connected; restoring `1` reconnects.

## Verified on / image

Xiaomi Mi Router 4A Gigabit, OpenWrt 24.10, RB1100AHx4 / RouterOS 7.25.1,
`capagent 0.7.2`, fixed `mt76x02-lib.ko`, pre-9999k wpad:

```
ssids=8  capagent=1  hostapd=7
capagent 0.7.2
```

* image:
  `0b5e47ce414c922431c850784dc8d74e90a685ae7e499b405a90e38a5f242eff`
  (7,537,762 B)
* `capagent-mipsel`:
  `0d7f14be424de3a575eb793dfdb26e71d61e57b34c88c37afb94c1b83fc912a4`
* `capagent-aarch64`:
  `7f214f25243caa04b34c37c952cf5323678c0a2a804f6181a655ccebef19b9ea`
* `mt76x02-lib.ko`:
  `1fb5b0cfe8a2211f795039d476d563da2350fe3b0d7bd0ee5bd8ca52e5670991`
* wpad md5 `d0092a8e35b26509390e9907c449f71e` (no `9999k`)

## Not changed

* 2.4 GHz multi-BSS hostapd, one hostapd per 5/6 GHz VAP, `KEEP_SEC=yes`.
* 6 GHz one radio + 3 dynamic virtuals at 160 MHz (hwsim).
* No static 5G, no fake radios.
