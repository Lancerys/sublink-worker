import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { createApp } from '../src/app/createApp.jsx';

const source = 'https://example.com/share/file/%E8%8A%82%E7%82%B9?token=fixture';
const ss = { name: 'SS', type: 'ss', server: 'ss.example.com', port: 443, cipher: 'aes-128-gcm', password: 'fixture' };
const trojan = { name: 'Trojan', type: 'trojan', server: 'trojan.example.com', port: 443, password: 'fixture', sni: 'tls.example.com' };
const anytls = { name: 'AnyTLS', type: 'anytls', server: 'anytls.example.com', port: 443, password: 'fixture' };

const upstream = {
    proxies: [ss, trojan, anytls],
    'proxy-providers': { excluded: { type: 'http', url: 'https://example.com/extra.yaml' } },
    'proxy-groups': [{ name: 'Excluded only', type: 'url-test', proxies: ['AnyTLS'] }]
};

function mockSubscription(payload) {
    return vi.stubGlobal('fetch', vi.fn(async () => new Response(yaml.dump(payload), {
        headers: { 'subscription-userinfo': 'upload=0; download=1; total=2' }
    })));
}

function requestClash(config, filtered = true) {
    const params = new URLSearchParams({ config, selectedRules: 'balanced' });
    if (filtered) params.set('ss_trojan_only', 'true');
    return createApp().request('/clash?' + params);
}

describe('Clash SS/Trojan-only export', () => {
    afterEach(() => vi.unstubAllGlobals());

    it('fetches an escaped remote URL and inlines exactly SS and Trojan', async () => {
        mockSubscription(upstream);
        const res = await requestClash(source);
        expect(res.status).toBe(200);
        expect(globalThis.fetch).toHaveBeenCalledWith(source, expect.any(Object));
        expect(res.headers.get('subscription-userinfo')).toBe('upload=0; download=1; total=2');
        const config = yaml.load(await res.text());
        expect(config.proxies.map(({ name, type }) => [name, type])).toEqual([['SS', 'ss'], ['Trojan', 'trojan']]);
        expect(config.proxies[1].sni).toBe(trojan.sni);
        expect(config['proxy-providers']).toBeUndefined();
        expect(config['proxy-groups'].some(group => group.use?.length)).toBe(false);
        expect(config['proxy-groups'].flatMap(group => [group.name, ...group.proxies ?? []])).not.toContain('AnyTLS');
        expect(config['proxy-groups'].map(group => group.name)).not.toContain('Excluded only');
    });

    it('keeps default remote provider behavior when the option is off', async () => {
        mockSubscription(upstream);
        const res = await requestClash(source, false);
        expect(res.status).toBe(200);
        const config = yaml.load(await res.text());
        expect(Object.values(config['proxy-providers']).map(provider => provider.url)).toEqual([source]);
    });

    it('filters pasted YAML and reports empty results explicitly', async () => {
        const res = await requestClash(yaml.dump(upstream));
        expect(res.status).toBe(200);
        expect(yaml.load(await res.text()).proxies.map(proxy => proxy.type)).toEqual(['ss', 'trojan']);
        const empty = await requestClash(yaml.dump({ proxies: [anytls] }));
        expect(empty.status).toBe(400);
        expect(await empty.text()).toContain('No Shadowsocks or Trojan nodes');
    });

    it('shows the setting on the home page', async () => {
        const res = await createApp().request('/');
        expect(await res.text()).toContain('Clash 仅保留 Shadowsocks 和 Trojan');
    });
});
