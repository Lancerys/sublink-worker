export const SUBSCRIPTION_PROTOCOLS = [
    { id: 'ss', type: 'shadowsocks', label: 'Shadowsocks' },
    { id: 'trojan', type: 'trojan', label: 'Trojan' },
    { id: 'vmess', type: 'vmess', label: 'VMess' },
    { id: 'vless', type: 'vless', label: 'VLESS' },
    { id: 'hysteria2', type: 'hysteria2', label: 'Hysteria2' },
    { id: 'tuic', type: 'tuic', label: 'TUIC' },
    { id: 'anytls', type: 'anytls', label: 'AnyTLS' }
];

export const DEFAULT_PROTOCOL_IDS = ['ss', 'trojan'];

export const SURGE_PROTOCOL_TYPES = new Set(['shadowsocks', 'trojan', 'vmess', 'hysteria2', 'tuic']);

export const XRAY_PROTOCOL_TYPES = new Set(['shadowsocks', 'trojan', 'vmess', 'vless', 'hysteria2']);
