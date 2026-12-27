-- ADLAB - Snort 3 snippets to merge into C:\Snort\etc\snort.lua
--
-- 1. Decode the networks used by the lab (adjust to your virtual switch subnet).
-- 2. Enable the port_scan preprocessor so Nmap / RustScan sweeps from the attacker
--    host show up in alert_fast (or unified2) output.
--
-- This file is a reference snippet, not a complete snort.lua.

-- 1) Network / port definitions
HOME_NET = "10.10.10.0/24"
EXTERNAL_NET = "any"

-- 2) Port scan detection (Snort 3 port_scan module)
port_scan = {
    protos = "all",          -- tcp, udp, icmp, ip, all
    scan_type = "all",       -- portscan, portsweep, decoy_portscan, distributed_portscan, all
    sense_level = "medium",  -- low | medium | high
    watch_ip = "10.10.10.0/24",
    ignore_scanners = { "10.10.10.10" },  -- optional: ignore known inventory scanners
    memcap = 100 * 1024 * 1024,
}

-- 3) Alert output example
alert_fast = {
    file = true,
    packet = false,
    limit = 10,
    output = "alert_fast.txt",
}

-- 4) Load the local rules (ADLAB Sigma-complement rules)
ips = {
    enable_builtin_rules = false,
    rules = [[
      include $SNORT_PATH/etc/adlab-local.rules
    ]],
}

-- Expected: nmap -sS 10.10.10.0/24 from the attacker generates "Priority 2:
-- Detection - TCP Portscan" / "portsweep" alerts in alert_fast.txt.
