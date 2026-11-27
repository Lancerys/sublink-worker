import { encodeBase64 } from '../utils.js';

const first = value => Array.isArray(value) ? value[0] : value;
const csv = value => Array.isArray(value) ? value.join(',') : value;
const encode = value => encodeURIComponent(value ?? '');
const hostPort = ({ server, server_port }) =>
    `${server.includes(':') && !server.startsWith('[') ? '[' + server + ']' : server}:${server_port}`;

function makeShareLink(scheme, auth, proxy, options) {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(options ?? {})) {
        if (value !== undefined && value !== null && value !== '') params.set(key, value);
    }
    return `${scheme}://${auth}@${hostPort(proxy)}${params.size ? '?' + params : ''}#${encode(proxy.tag)}`;
}

function tlsParams(proxy) {
    const tls = proxy.tls;
    const reality = tls?.reality?.enabled ? tls.reality : null;
    return {
        security: reality ? 'reality' : tls?.enabled ? 'tls' : 'none',
        sni: tls?.server_name,
        fp: tls?.utls?.fingerprint,
        alpn: csv(proxy.alpn ?? tls?.alpn),
        allowInsecure: tls?.insecure ? '1' : undefined,
        pbk: reality?.public_key,
        sid: reality?.short_id,
        'support-x25519mlkem768': reality?.support_x25519mlkem768
    };
}

function transportParams(transport) {
    return {
        type: transport?.type || 'tcp',
        host: csv(transport?.headers?.host ?? transport?.headers?.Host ?? transport?.host),
        path: first(transport?.path),
        serviceName: transport?.service_name,
        mode: transport?.mode
    };
}

function encodeShadowsocks(proxy) {
    if (!proxy.method || proxy.password == null) return null;
    const auth = encodeBase64(`${proxy.method}:${proxy.password}`).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const obfsKeys = { mode: 'obfs', host: 'obfs-host', path: 'obfs-uri' };
    const plugin = proxy.plugin === 'obfs' ? 'obfs-local' : proxy.plugin;
    const fields = Object.entries(proxy.plugin_opts || {}).map(([key, value]) => {
        const name = plugin === 'obfs-local' ? obfsKeys[key] ?? key : key;
        return value === true ? name : `${name}=${value}`;
    });
    const pluginParam = plugin ? [plugin, ...fields].join(';') : undefined;
    return makeShareLink('ss', auth, proxy, { plugin: pluginParam });
}

export function encodeShareLink(proxy) {
    if (!proxy || typeof proxy.server !== 'string' || !proxy.server || !proxy.server_port) return null;
    const tls = tlsParams(proxy);
    const transport = transportParams(proxy.transport);

    switch (proxy.type) {
        case 'shadowsocks':
            return encodeShadowsocks(proxy);
        case 'trojan':
            return proxy.password == null ? null : makeShareLink('trojan', encode(proxy.password), proxy, {
                ...transport, ...tls, flow: proxy.flow
            });
        case 'vless':
            return !proxy.uuid ? null : makeShareLink('vless', encode(proxy.uuid), proxy, {
                ...transport, ...tls, encryption: proxy.encryption || 'none', flow: proxy.flow
            });
        case 'vmess':
            return !proxy.uuid ? null : 'vmess://' + encodeBase64(JSON.stringify({
                v: '2', ps: proxy.tag, add: proxy.server, port: String(proxy.server_port),
                id: proxy.uuid, aid: String(proxy.alter_id ?? 0), scy: proxy.security || 'auto',
                net: transport.type, type: 'none', host: transport.host,
                path: transport.serviceName ?? transport.path, tls: tls.security === 'tls' ? 'tls' : '',
                sni: tls.sni, fp: tls.fp, alpn: tls.alpn, 'skip-cert-verify': proxy.tls?.insecure
            }));
        case 'hysteria2':
            return proxy.password == null ? null : makeShareLink('hysteria2', encode(proxy.password), proxy, {
                ...tls, obfs: proxy.obfs?.type, 'obfs-password': proxy.obfs?.password,
                mport: proxy.ports, 'hop-interval': proxy.hop_interval, up: proxy.up, down: proxy.down
            });
        default:
            return null;
    }
}
