import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { createApp } from '../src/app/createApp.jsx';
import { decodeBase64 } from '../src/utils.js';
import { ProxyParser } from '../src/parsers/ProxyParser.js';
import { DEFAULT_PROTOCOL_IDS, SUBSCRIPTION_PROTOCOLS } from '../src/config/protocolFilter.js';

const source = 'https://example.com/share/file/%E8%8A%82%E7%82%B9?token=fixture';
const config = {
    proxies: [
        { name: 'SS', type: 'ss', server: 'ss.example.com', port: 443, cipher: 'aes-128-gcm', password: 'fixture/密码' },
        { name: 'Trojan', type: 'trojan', server: 'trojan.example.com', port: 443, password: 'p%40ss@#', sni: 'tls.example.com' },
        { name: 'VMess', type: 'vmess', server: 'vmess.example.com', port: 443, uuid: '11111111-2222-4333-8444-555555555555' },
        { name: 'AnyTLS', type: 'anytls', server: 'anytls.example.com', port: 443, password: 'fixture' }
    ],
    'proxy-providers': { external: { type: 'http', url: 'https://example.com/extra.yaml' } },
    'proxy-groups': [{ name: 'AnyTLS only', type: 'url-test', proxies: ['AnyTLS'] }]
};

function request(route, protocols, headers) {
    const params = new URLSearchParams({ config: source, selectedRules: 'minimal', protocols: protocols.join(',') });
    return createApp().request('/' + route + '?' + params, { headers });
}

function mockSource() {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(yaml.dump(config), {
        headers: { 'subscription-userinfo': 'upload=0; download=1; total=2' }
    })));
}

describe('unified subscription protocol filtering', () => {
    afterEach(() => vi.unstubAllGlobals());

    it('offers all supported types and selects only the two defaults on the page', async () => {
        const html = await (await createApp().request('/')).text();
        const boxes = [...html.matchAll(/<input[^>]+x-model="selectedProtocols"[^>]*>/g)].map(([s]) => s);
        expect(boxes).toHaveLength(SUBSCRIPTION_PROTOCOLS.length);
        expect(boxes.filter(s => s.includes('checked')).map(s => s.match(/value="([^"]+)"/)[1])).toEqual(DEFAULT_PROTOCOL_IDS);
    });

    it.each(['clash', 'singbox', 'surge', 'xray'])('keeps only SS and Trojan for %s from remote YAML', async route => {
        mockSource();
        const res = await request(route, DEFAULT_PROTOCOL_IDS);
        expect(res.status).toBe(200);
        expect(globalThis.fetch).toHaveBeenCalledWith(source, expect.anything());
        expect(res.headers.get('subscription-userinfo')).toContain('total=2');
        const output = await res.text();
        expect(output).not.toContain('anytls.example.com');
        expect(output).not.toContain('vmess.example.com');
        expect(output).not.toContain('example.com/extra.yaml');

        if (route === 'clash') {
            expect(yaml.load(output).proxies.map(p => p.type)).toEqual(['ss', 'trojan']);
        } else if (route === 'singbox') {
            expect(JSON.parse(output).outbounds.filter(p => p.server).map(p => p.type)).toEqual(['shadowsocks', 'trojan']);
        } else if (route === 'surge') {
            expect(output).toMatch(/^SS = ss, ss.example.com,/m);
            expect(output).toMatch(/^Trojan = trojan, trojan.example.com,/m);
        } else {
            const links = decodeBase64(output).split('\n');
            expect(links.map(link => link.split(':')[0])).toEqual(['ss', 'trojan']);
            const [ss, trojan] = await Promise.all(links.map(link => ProxyParser.parse(link)));
            expect(ss.password).toBe(config.proxies[0].password);
            expect(trojan.password).toBe(config.proxies[1].password);
            expect(trojan.tls.server_name).toBe(config.proxies[1].sni);
        }
    });

    it.each(['clash', 'singbox', 'surge', 'xray'])('allows selecting VMess without either default for %s', async route => {
        mockSource();
        const res = await request(route, ['vmess']);
        expect(res.status).toBe(200);
        const result = await res.text();
        if (route === 'xray') {
            const [item] = decodeBase64(result).split('\n');
            expect((await ProxyParser.parse(item)).server).toBe('vmess.example.com');
        } else {
            expect(result).toContain('vmess.example.com');
            expect(result).not.toContain('trojan.example.com');
            expect(result).not.toMatch(/\bss\.example\.com/);
        }
    });

    it('retains AnyTLS where usable and skips incompatible targets', async () => {
        mockSource();
        expect(await (await request('clash', ['anytls'])).text()).toContain('anytls.example.com');
        expect(await (await request('singbox', ['anytls'])).text()).toContain('anytls.example.com');
        for (const [route, headers] of [['surge'], ['xray'], ['singbox', { 'User-Agent': 'sing-box/1.11.0' }]]) {
            const unsupported = await request(route, ['anytls'], headers);
            expect(unsupported.status).toBe(400);
            expect(await unsupported.text()).toContain('No nodes match');
        }
    });

    it('preserves existing Xray-compatible share links and their percent escapes', async () => {
        const extra = 'trojan://p%40ss@example.com:443?security=tls&sni=example.com#A';
        const unsupported = 'anytls://pw@example.com:443?sni=example.com#B';
        vi.stubGlobal('fetch', vi.fn(async () => new Response(extra + '\n' + unsupported)));
        const response = await request('xray', ['trojan', 'anytls']);
        expect(response.status).toBe(200);
        expect(decodeBase64(await response.text())).toBe(extra);
    });

    it.each(['clash', 'singbox', 'surge', 'xray'])('rejects an explicitly empty selection on %s', async route => {
        mockSource();
        const res = await request(route, []);
        expect(res.status).toBe(400);
        expect(globalThis.fetch).not.toHaveBeenCalled();
    });
});
