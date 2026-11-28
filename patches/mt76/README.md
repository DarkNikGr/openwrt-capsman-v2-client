# mt76x02 patches for RouterOS dynamic 5 GHz provisioning

Two patches against `openwrt/mt76` at
`8e4f72b682e9070108536507c5e2720b18c3816d` (the module in the OpenWrt 24.10
Xiaomi image, `mt76-2025.01.14~8e4f72b6`):

| file | what |
|---|---|
| `0001-mt76x02-dynamic-bssid-rx-and-txack.patch` | sequential BSS slots, clear `DROP_NOT_TO_ME`, first version of the TX-ACK promotion |
| `0002-mt76x02-inline-txack.patch` | fix the ACK promotion to decide from `hdr->addr2` (the status fill clobbers `info->control.vif`); remove the diagnostic params |

Apply in that order (`patch -p1`). The final module has only
`accept_any_bssid` and `force_ack_status`.

## Why

RouterOS derives dynamic virtual AP BSSIDs as `master[0] | 0x02` with the
last octet incremented:

```
28:D1:27:1B:2D:83  master
2A:D1:27:1B:2D:85  virtual1
2A:D1:27:1B:2D:86  virtual2
2A:D1:27:1B:2D:87  virtual3
```

On mt76x02 that breaks in three places:

1. **BSS slot.** Stock derives the slot from BSSID byte 0 only, so all three
   `2A:...` vifs map to slot 1 and the second one fails with `-EBUSY`.
2. **RX address comparator.** The MAC compares the received RA against the
   single radio base (`MT_MAC_ADDR`/`MT_MAC_BSSID`). `MT_RX_FILTR_CFG` bit 2
   (`PROMISC` in mt76, `DROP_NOT_TO_ME` in the rt2800 documentation of the
   same MAC block) drops frames whose RA does not match. Frames for
   `...:85/86/87` never reach mac80211, so hostapd never sees Auth.
3. **TX ACK comparator.** The same single-base matcher rejects the peer's ACK
   for an out-of-prefix BSSID, so `MT_TX_STAT_FIFO_SUCCESS` stays 0 even
   though the station received the frame and ACKed it. hostapd logs `did not
   acknowledge authentication response` and drops the station before the
   4-way.

The patches assign the first free slot (`__ffs64(~vif_mask)`), clear
`DROP_NOT_TO_ME` for out-of-prefix AP vifs, and promote `ack_req=1,
success=0` to `IEEE80211_TX_STAT_ACK` for unicast frames on those vifs. The
promotion uses the frame's `addr2` (our TX address), not `info->control.vif`,
because `mt76x02_mac_fill_tx_status()` clears that union member before the
check. The stock 2.4 GHz mt7603e path is untouched.

This driver fix replaces the v0.7.0/v0.7.1 hostapd `9999k` no-ACK tolerance;
hostapd is no longer patched for this case.

## Build

Use the exact OpenWrt 24.10 kernel/toolchain/mac80211 backports of the image
(`6.6.73`, GCC 13.3.0, backports 6.12.6). In a buildroot or SDK that contains
`package/kernel/mt76`:

```
mkdir -p package/kernel/mt76/patches
cp patches/mt76/0001-mt76x02-*.patch package/kernel/mt76/patches/
cp patches/mt76/0002-mt76x02-*.patch package/kernel/mt76/patches/
make package/kernel/mt76/clean
make package/kernel/mt76/compile
```

Collect `mt76x02-lib.ko` from
`build_dir/target-mipsel_24kc_musl/mt76-*/mt76x02-lib.ko`; verify:

```
modinfo mt76x02-lib.ko | grep -E 'vermagic|depends|parm'
# vermagic: 6.6.73 SMP mod_unload MIPS32_R2 32BIT
# depends: mt76
# parm: accept_any_bssid:bool force_ack_status:bool
```

The prebuilt artifact used for v0.7.2 is `mt76x02-lib.ko`
(sha256 `1fb5b0cfe8a2211f795039d476d563da2350fe3b0d7bd0ee5bd8ca52e5670991`)
in the release bundle.

## Image / install

The module is installed on its own; **do not replace `mt76.ko`** (that module
must keep its `mac80211,cfg80211` dependencies). The working set is:

```
stock  mt76.ko mt76x2-common.ko mt76x2e.ko
patch  mt76x02-lib.ko
```

`scripts/build-image.sh` accepts `MT76X02_KO=/path/to/mt76x02-lib.ko` and
overlays it at `/lib/modules/<kernel>/mt76x02-lib.ko`.

On a running device:

```
cp mt76x02-lib.ko /lib/modules/$(uname -r)/mt76x02-lib.ko
depmod -a
reboot
```

Then use a normal provisioning rule with `master-configuration` +
`slave-configurations`; the CAP config must have `KEEP_SEC=yes`. The manager
derives `2A:...:85/86/87`, the CAP starts one hostapd per VAP automatically,
and all four 5 GHz BSSes authenticate.
