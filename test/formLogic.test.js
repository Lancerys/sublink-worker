import { describe, it, expect } from 'vitest';
import { formLogicFn } from '../src/components/formLogic.js';

describe('formLogic toString fix', () => {
  it('includes parseSurgeConfigInput definition in toString output', () => {
    const fnString = formLogicFn.toString();

    // Verify the function references parseSurgeConfigInput
    expect(fnString).toContain('parseSurgeConfigInput');

    // Verify the arrow function definitions ARE included
    expect(fnString).toMatch(/(?:const|var|let)\s+parseSurgeConfigInput\s*=/);
    expect(fnString).toMatch(/(?:const|var|let)\s+parseSurgeValue\s*=/);
    expect(fnString).toMatch(/(?:const|var|let)\s+convertSurgeIniToJson\s*=/);
  });

  it('does not contain __name calls that break in browser runtime', () => {
    const fnString = formLogicFn.toString();
    // Ensure no function declarations that esbuild would inject __name() for
    expect(fnString).not.toMatch(/^\s*function\s+parseSurgeValue\b/m);
    expect(fnString).not.toMatch(/^\s*function\s+convertSurgeIniToJson\b/m);
    expect(fnString).not.toMatch(/^\s*function\s+parseSurgeConfigInput\b/m);
  });

  it('formData() returns a valid Alpine data object', () => {
    // Simulate browser global environment using Function constructor
    const fakeWindow = { APP_TRANSLATIONS: {}, PREDEFINED_RULE_SETS: {} };
    const fn = new Function('window', '(' + formLogicFn.toString() + ')(); return window;');
    const result = fn(fakeWindow);
    const data = result.formData();
    expect(typeof data.submitForm).toBe('function');
    expect(typeof data.toggleAccordion).toBe('function');
    expect(data.showAdvanced).toBe(false);
  });
  it('uses one protocol selection for all four generated links', async () => {
    const window = {
      location: { origin: 'https://example.com', search: '' },
      APP_TRANSLATIONS: {},
      SUBSCRIPTION_PROTOCOLS: [{ id: 'ss' }, { id: 'trojan' }, { id: 'vmess' }],
      DEFAULT_PROTOCOL_IDS: ['ss', 'trojan']
    };
    const document = { querySelector: () => null };
    const run = new Function('window', 'document', 'setTimeout', '(' + formLogicFn.toString() + ')();');
    run(window, document, () => {});
    const data = window.formData();
    data.protocolOptions = window.SUBSCRIPTION_PROTOCOLS;
    data.populateFormFromUrl(new URL('https://example.com/clash?config=SSLINK&protocols=vmess'));
    await data.submitForm();
    expect(Object.keys(data.generatedLinks).sort()).toEqual(['clash', 'singbox', 'surge', 'xray']);
    for (const link of Object.values(data.generatedLinks)) {
      expect(new URL(link).searchParams.get('protocols')).toBe('vmess');
    }
    data.populateFormFromUrl(new URL('https://example.com/clash?config=SSLINK&ss_trojan_only=true'));
    expect(data.selectedProtocols).toEqual(['ss', 'trojan']);
  });
});
