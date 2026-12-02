//! Stage-25 AI Spyware & C2 Exfiltration Network Firewall (`GUARD-0`/`GUARD-1` TX Gate)!

use crate::net::{OutboundPacketMeta, ETHERTYPE_ARP};
use crate::security::policy::{BinaryOrigin, ProcessId};

/*
 Direct smackdown for security gap #6 (Spyware / OTP stealers / Trojan C2 phoning home):
 Every outbound packet heading for `virtio_net` passes an O(1) bouncer check in
 `NetworkFirewall::inspect_outbound()`:
 1. **Airplane / Radio-Off Kill Switch**: Wi-Fi & 5G off? Every app packet hits a brick wall!
 2. **Foreground Sideload Freedom**: Sideload all you want — legit foreground traffic (HTTPS 443,
    DNS 53, NTP 123, system ARP) cruises through **ALLOWED** at zero latency!
 3. **Silent Background Exfil Block**: No `NetworkBackground` clearance (especially cracked/unsigned
    apps)? Zero sneaky background phoning home allowed — FAFO at runtime!
 4. **C2 / Reverse-Shell Port Trap (`4444`, `1337`, `6667`, `31337`)**: Instant verdict
    **`HaltAndQuarantineSpyware`** — packet dropped + perp logged straight to AI Guard Quarantine!

 NOTE: Pure O(1) integer checks, zero heap, zero bloated regex — battery stays happy!
 FUTURE FIX: Add TLS SNI inspection & live DNS reputation filtering in Stage-26+.
                "OTP stealers & C2 beacons get ratio'd at the TX gate!"
                                                    - 21/11/2026: RozukenZ
 */

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetAppContext {
    pub pid: ProcessId,
    pub origin: BinaryOrigin,
    pub background_mode: bool,
    pub bg_net_permitted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallVerdict {
    Allow,
    BlockRadioOff,
    BlockBackgroundExfiltration,
    HaltAndQuarantineSpyware { reason: &'static str },
}

/// Zero-heap kernel outbound packet firewall integrated with AI Security Guard.
pub struct NetworkFirewall {
    pub radio_enabled: bool,
    pub packets_allowed: u64,
    pub packets_blocked: u64,
    pub spyware_quarantined: u64,
}

impl NetworkFirewall {
    pub const fn new() -> Self {
        Self {
            radio_enabled: true,
            packets_allowed: 0,
            packets_blocked: 0,
            spyware_quarantined: 0,
        }
    }

    /// Evaluates one outbound packet in O(1) before `virtio_net::send_ethernet_frame()`.
    pub fn inspect_outbound(
        &mut self,
        ctx: &NetAppContext,
        pkt: &OutboundPacketMeta,
    ) -> FirewallVerdict {
        // 1. Hardware radio kill switch (Wi-Fi & 5G both disabled in Control Center)
        if !self.radio_enabled {
            self.packets_blocked = self.packets_blocked.saturating_add(1);
            return FirewallVerdict::BlockRadioOff;
        }

        // 2. Kernel ARP neighbor discovery is always allowed
        if pkt.ethertype == ETHERTYPE_ARP {
            self.packets_allowed = self.packets_allowed.saturating_add(1);
            return FirewallVerdict::Allow;
        }

        // 3. Known high-risk C2 / Metasploit / IRC-botnet / reverse-shell destination ports!
        if is_known_c2_port(pkt.dst_port) {
            self.packets_blocked = self.packets_blocked.saturating_add(1);
            self.spyware_quarantined = self.spyware_quarantined.saturating_add(1);
            return FirewallVerdict::HaltAndQuarantineSpyware {
                reason: "COVERT C2 / REVERSE SHELL PORT",
            };
        }

        // 4. Silent large exfiltration from unsigned/cracked background app on non-standard port!
        let is_standard_port = matches!(pkt.dst_port, 53 | 80 | 123 | 443);
        if ctx.background_mode
            && matches!(ctx.origin, BinaryOrigin::UnknownUnsigned)
            && !is_standard_port
            && pkt.payload_len >= 256
        {
            self.packets_blocked = self.packets_blocked.saturating_add(1);
            self.spyware_quarantined = self.spyware_quarantined.saturating_add(1);
            return FirewallVerdict::HaltAndQuarantineSpyware {
                reason: "UNSIGNED BG DATA EXFILTRATION",
            };
        }

        // 5. Enforce opt-in background network permission (iOS-grade background efficiency & privacy!)
        if ctx.background_mode && !ctx.bg_net_permitted {
            self.packets_blocked = self.packets_blocked.saturating_add(1);
            return FirewallVerdict::BlockBackgroundExfiltration;
        }

        // 6. Default-allow foreground & permitted background traffic (Android sideload freedom!)
        self.packets_allowed = self.packets_allowed.saturating_add(1);
        FirewallVerdict::Allow
    }

    /// Stage-27: O(1) AI Spyware DNS Reputation Filter — blocks known C2/OTP-stealer domains before TX!
    pub fn inspect_dns_query(&mut self, domain: &str) -> FirewallVerdict {
        if !self.radio_enabled {
            self.packets_blocked = self.packets_blocked.saturating_add(1);
            return FirewallVerdict::BlockRadioOff;
        }
        let d = domain.trim().trim_end_matches('.');
        if is_blocked_spyware_domain(d) {
            self.packets_blocked = self.packets_blocked.saturating_add(1);
            self.spyware_quarantined = self.spyware_quarantined.saturating_add(1);
            return FirewallVerdict::HaltAndQuarantineSpyware {
                reason: "MALICIOUS C2 / PHISHING DNS DOMAIN",
            };
        }
        FirewallVerdict::Allow
    }
}

const fn is_known_c2_port(port: u16) -> bool {
    matches!(port, 1337 | 4444 | 5555 | 6667 | 31337)
}

fn is_blocked_spyware_domain(domain: &str) -> bool {
    // Pure zero-alloc ASCII case-insensitive substring check against known C2 / OTP stealer markers
    const PATTERNS: [&[u8]; 4] = [b"evil-c2", b"steal-otp", b"ransom-key", b"malware-dropper"];
    let bytes = domain.as_bytes();
    for pat in PATTERNS {
        if bytes.len() < pat.len() {
            continue;
        }
        let mut i = 0usize;
        while i + pat.len() <= bytes.len() {
            let mut matched = true;
            let mut j = 0usize;
            while j < pat.len() {
                if bytes[i + j].to_ascii_lowercase() != pat[j] {
                    matched = false;
                    break;
                }
                j += 1;
            }
            if matched {
                return true;
            }
            i += 1;
        }
    }
    false
}
