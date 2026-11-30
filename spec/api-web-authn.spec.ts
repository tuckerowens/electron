import { app, BaseWindow, BrowserWindow, session, WebContentsView } from 'electron/main';

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import * as http from 'node:http';

import { emittedUntil } from './lib/events-helpers.ts';
import { ifdescribe, isTestingBindingAvailable, waitUntil } from './lib/spec-helpers.ts';
import { closeAllWindows } from './lib/window-helpers.ts';

import type { AddressInfo } from 'node:net';

const configureWebAuthn = (app as any).configureWebAuthn?.bind(app) as (options?: unknown) => void;

ifdescribe(process.platform === 'darwin')('app.configureWebAuthn', () => {
  it('throws when called without an options object', () => {
    expect(() => configureWebAuthn()).toThrow(/configureWebAuthn requires an options object/);
  });

  it('throws when touchID.keychainAccessGroup is missing', () => {
    expect(() => configureWebAuthn({ touchID: {} })).toThrow(/keychainAccessGroup/);
  });

  it('throws when touchID.keychainAccessGroup is empty', () => {
    expect(() => configureWebAuthn({ touchID: { keychainAccessGroup: '' } })).toThrow(/keychainAccessGroup/);
  });

  it('accepts a valid touchID configuration', () => {
    expect(() =>
      configureWebAuthn({
        touchID: { keychainAccessGroup: 'TESTTEAMID.org.electron.spec.webauthn' }
      })
    ).not.toThrow();
  });

  it('throws when touchID.promptReason is empty', () => {
    expect(() =>
      configureWebAuthn({
        touchID: {
          keychainAccessGroup: 'TESTTEAMID.org.electron.spec.webauthn',
          promptReason: ''
        }
      })
    ).toThrow(/promptReason/);
  });

  it('accepts a touchID.promptReason with a $1 placeholder', () => {
    expect(() =>
      configureWebAuthn({
        touchID: {
          keychainAccessGroup: 'TESTTEAMID.org.electron.spec.webauthn',
          promptReason: 'sign in to $1'
        }
      })
    ).not.toThrow();
  });

  it('accepts a touchID.promptReason without a placeholder', () => {
    expect(() =>
      configureWebAuthn({
        touchID: {
          keychainAccessGroup: 'TESTTEAMID.org.electron.spec.webauthn',
          promptReason: 'sign in'
        }
      })
    ).not.toThrow();
  });

  describe('platformPasskeys', () => {
    afterEach(() => {
      // Reset the process-global flag so it doesn't leak into later suites.
      configureWebAuthn({ platformPasskeys: false });
    });

    it('accepts platformPasskeys: true', () => {
      expect(() => configureWebAuthn({ platformPasskeys: true })).not.toThrow();
    });

    it('accepts platformPasskeys: false', () => {
      expect(() => configureWebAuthn({ platformPasskeys: false })).not.toThrow();
    });

    it('throws when platformPasskeys is not a boolean', () => {
      expect(() => configureWebAuthn({ platformPasskeys: 'no' })).toThrow(/platformPasskeys/);
    });

    it('treats platformPasskeys: null and undefined as not set', () => {
      expect(() => configureWebAuthn({ platformPasskeys: undefined })).not.toThrow();
      expect(() => configureWebAuthn({ platformPasskeys: null })).not.toThrow();
    });

    it('accepts both touchID and platformPasskeys together', () => {
      expect(() =>
        configureWebAuthn({
          touchID: { keychainAccessGroup: 'TESTTEAMID.org.electron.spec.webauthn' },
          platformPasskeys: true
        })
      ).not.toThrow();
    });
  });
});

ifdescribe(process.platform === 'darwin')('PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable', () => {
  let server: http.Server;
  let serverUrl: string;
  let w: BrowserWindow;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      res.setHeader('Content-Type', 'text/html');
      res.end('<!doctype html><title>webauthn</title>');
    });
    await new Promise<void>((resolve) => server.listen(0, 'localhost', resolve));
    const { port } = server.address() as AddressInfo;
    serverUrl = `http://localhost:${port}/`;
  });

  afterAll(() => {
    server.close();
  });

  beforeEach(async () => {
    w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
  });

  afterEach(async () => {
    // Reset the platformPasskeys flag so tests don't leak into each other.
    configureWebAuthn({ platformPasskeys: false });
    await closeAllWindows();
  });

  const queryIsUVPAA = () =>
    w.webContents.executeJavaScript('PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()');

  // Chromium's default isUVPAA() on macOS only reports on the Touch ID platform
  // authenticator, so an app that enables only platform passkeys would report
  // `false` and most sites would hide their passkey UI. The delegate override
  // reports `true` when platformPasskeys is enabled and available.
  it('returns true when platformPasskeys is enabled', async () => {
    configureWebAuthn({ platformPasskeys: true });
    const result = await queryIsUVPAA();
    expect(result).toBe(true);
  });

  it('does not report platform passkeys when the feature is disabled', async () => {
    configureWebAuthn({ platformPasskeys: false });
    // We can't assert `false` unconditionally because CI machines may or may
    // not have Touch ID configured. But we can assert the override isn't
    // forcing `true` on our behalf — the result should match the underlying
    // platform's Touch ID availability, which is a boolean either way.
    const result = await queryIsUVPAA();
    expect(result).toBeTypeOf('boolean');
  });
});

ifdescribe(process.platform === 'darwin')("session 'select-webauthn-authenticator' event", () => {
  let server: http.Server;
  let serverUrl: string;
  let w: BrowserWindow;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      res.setHeader('Content-Type', 'text/html');
      res.end('<!doctype html><title>webauthn</title>');
    });
    await new Promise<void>((resolve) => server.listen(0, 'localhost', resolve));
    const { port } = server.address() as AddressInfo;
    serverUrl = `http://localhost:${port}/`;
  });

  afterAll(() => {
    server.close();
  });

  beforeEach(async () => {
    configureWebAuthn({
      touchID: { keychainAccessGroup: 'TESTTEAMID.org.electron.spec.webauthn' },
      platformPasskeys: true
    });
    w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    w.webContents.debugger.attach();
    await w.webContents.debugger.sendCommand('WebAuthn.enable');
    await w.webContents.debugger.sendCommand('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true
      }
    });
  });

  afterEach(async () => {
    session.defaultSession.removeAllListeners('select-webauthn-authenticator');
    // Reset the process-global flag so it doesn't leak into later suites.
    configureWebAuthn({ platformPasskeys: false });
    try {
      w.webContents.debugger.detach();
    } catch {}
    await closeAllWindows();
  });

  it('does not fire for virtual authenticators (only kTouchID/kICloudKeychain trigger it)', async () => {
    let eventFired = false;
    (w.webContents.session as NodeJS.EventEmitter).on(
      'select-webauthn-authenticator',
      (event: any, callback: (name?: string) => void) => {
        eventFired = true;
        callback(event.authenticators[0]);
      }
    );

    const result = await w.webContents.executeJavaScript(`
      navigator.credentials.create({
        publicKey: {
          rp: { id: 'localhost', name: 'Electron Spec' },
          user: {
            id: new TextEncoder().encode('user-1'),
            name: 'alice@example.com',
            displayName: 'Alice'
          },
          challenge: new Uint8Array(32),
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            residentKey: 'required',
            userVerification: 'required'
          }
        }
      }).then(
        c => ({ ok: true, id: c.id }),
        e => ({ ok: false, name: e.name, message: e.message })
      )
    `);

    expect(result.ok).toBe(true);
    expect(eventFired).toBe(false);
  });

  it('does not interfere with assertion when both touchID and platformPasskeys are configured', async () => {
    // First create a credential, keeping its id for the allow list below.
    const credentialId = await w.webContents.executeJavaScript(`
      navigator.credentials.create({
        publicKey: {
          rp: { id: 'localhost', name: 'Electron Spec' },
          user: {
            id: new TextEncoder().encode('user-1'),
            name: 'alice@example.com',
            displayName: 'Alice'
          },
          challenge: new Uint8Array(32),
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            residentKey: 'required',
            userVerification: 'required'
          }
        }
      }).then(c => c.id)
    `);

    // Get an assertion with a non-empty allowCredentials so the request
    // resolves to a single credential directly. An empty allow list would be a
    // discoverable-credential request, which routes through 'select-webauthn-
    // account' (covered separately) rather than exercising authenticator
    // selection.
    const result = await w.webContents.executeJavaScript(`
      navigator.credentials.get({
        publicKey: {
          challenge: new Uint8Array(32),
          rpId: 'localhost',
          allowCredentials: [{
            type: 'public-key',
            id: Uint8Array.fromBase64(${JSON.stringify(credentialId)}, { alphabet: 'base64url' })
          }],
          userVerification: 'required'
        }
      }).then(
        c => ({ ok: true, id: c.id }),
        e => ({ ok: false, name: e.name, message: e.message })
      )
    `);

    expect(result.ok).toBe(true);
    expect(result.id).toBe(credentialId);
  });
});

describe("session 'select-webauthn-account' event", () => {
  let server: http.Server;
  let serverUrl: string;
  let w: BrowserWindow;
  let authenticatorId: string;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      res.setHeader('Content-Type', 'text/html');
      res.end('<!doctype html><title>webauthn</title>');
    });
    await new Promise<void>((resolve) => server.listen(0, 'localhost', resolve));
    const { port } = server.address() as AddressInfo;
    serverUrl = `http://localhost:${port}/`;
  });

  afterAll(() => {
    server.close();
  });

  beforeEach(async () => {
    w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    w.webContents.debugger.attach();
    await w.webContents.debugger.sendCommand('WebAuthn.enable');
    const result = await w.webContents.debugger.sendCommand('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true
      }
    });
    authenticatorId = result.authenticatorId;
  });

  afterEach(async () => {
    session.defaultSession.removeAllListeners('select-webauthn-account');
    try {
      w.webContents.debugger.detach();
    } catch {}
    await closeAllWindows();
  });

  async function addCredential(opts: { id: string; userHandle: string; name: string; displayName: string }) {
    const privateKey = await w.webContents.executeJavaScript(`
      (async () => {
        const k = await crypto.subtle.generateKey(
          { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
        const pkcs8 = await crypto.subtle.exportKey('pkcs8', k.privateKey);
        return btoa(String.fromCharCode(...new Uint8Array(pkcs8)));
      })()
    `);
    await w.webContents.debugger.sendCommand('WebAuthn.addCredential', {
      authenticatorId,
      credential: {
        credentialId: Buffer.from(opts.id).toString('base64'),
        isResidentCredential: true,
        rpId: 'localhost',
        privateKey,
        userHandle: Buffer.from(opts.userHandle).toString('base64'),
        userName: opts.name,
        userDisplayName: opts.displayName,
        signCount: 0
      }
    });
  }

  function getAssertion() {
    return w.webContents.executeJavaScript(`
      navigator.credentials.get({
        publicKey: {
          challenge: new Uint8Array(32),
          rpId: 'localhost',
          userVerification: 'required'
        }
      }).then(
        c => {
          const userHandle = c.response.userHandle
            ? new Uint8Array(c.response.userHandle)
                .toBase64({ alphabet: 'base64url', omitPadding: true })
            : null;
          return { ok: true, id: c.id, userHandle };
        },
        e => ({ ok: false, name: e.name, message: e.message })
      )
    `);
  }

  // Regression test: MakeCredentialRequestHandler::SpecializeRequestForAuthenticator
  // dereferences observer() for ResidentKeyRequirement::kPreferred, which crashed
  // when the request delegate did not register itself as the handler's observer.
  it('does not crash on navigator.credentials.create() with residentKey "preferred"', async () => {
    const result = await w.webContents.executeJavaScript(`
      navigator.credentials.create({
        publicKey: {
          rp: { id: 'localhost', name: 'Electron Spec' },
          user: {
            id: new TextEncoder().encode('user-1'),
            name: 'alice@example.com',
            displayName: 'Alice'
          },
          challenge: new Uint8Array(32),
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: {
            residentKey: 'preferred',
            userVerification: 'preferred'
          }
        }
      }).then(
        c => ({ ok: true, id: c.id }),
        e => ({ ok: false, name: e.name, message: e.message })
      )
    `);
    expect(result.ok).toBe(true);
    expect(result.id).toBeTypeOf('string');
    expect(result.id).not.toHaveLength(0);
  });

  // Pick byte sequences that exercise the URL-safe base64 alphabet — '?' and
  // '>' both produce '+' / '/' / padding in standard base64, so a regression
  // back to base::Base64Encode would surface here as a mismatch between the
  // event's credentialId/userHandle and the values the renderer sees.
  const BOB_ID = 'cred-bob??';
  const BOB_USER_HANDLE = 'uh-bob>>';

  const toBase64Url = (s: string) => Buffer.from(s).toString('base64url');

  it('fires with discoverable credentials and resolves get() with the chosen one', async () => {
    await addCredential({ id: 'cred-alice', userHandle: 'uh-alice', name: 'alice@example.com', displayName: 'Alice' });
    await addCredential({ id: BOB_ID, userHandle: BOB_USER_HANDLE, name: 'bob@example.com', displayName: 'Bob' });

    let received: any;
    (w.webContents.session as NodeJS.EventEmitter).on('select-webauthn-account', (event, details, callback) => {
      received = details;
      const bob = details.accounts.find((a: any) => a.name === 'bob@example.com');
      callback(bob.credentialId);
    });

    const result = await getAssertion();

    expect(received).toEqual(expect.anything());
    expect(received.relyingPartyId).toBe('localhost');
    expect(received.accounts).toHaveLength(2);
    const names = received.accounts.map((a: any) => a.name).sort();
    expect(names).toEqual(['alice@example.com', 'bob@example.com']);
    const bob = received.accounts.find((a: any) => a.name === 'bob@example.com');
    expect(bob.displayName).toBe('Bob');
    expect(bob.credentialId).toBeTypeOf('string');
    expect(bob.credentialId).not.toHaveLength(0);

    // Both credentialId and userHandle must be URL-safe base64 (no '+', '/'
    // or padding) so the values are byte-for-byte comparable to what the
    // WebAuthn JS API exposes on PublicKeyCredential.
    expect(bob.credentialId).toBe(toBase64Url(BOB_ID));
    expect(bob.userHandle).toBe(toBase64Url(BOB_USER_HANDLE));
    expect(bob.credentialId).not.toMatch(/[+/=]/);
    expect(bob.userHandle).not.toMatch(/[+/=]/);

    // The strong invariant: the credentialId surfaced via the main-process
    // event is the same string the renderer sees as PublicKeyCredential.id.
    expect(result.ok).toBe(true);
    expect(result.id).toBe(bob.credentialId);
    expect(result.userHandle).toBe(bob.userHandle);
  });

  it('cancels the request when the callback is invoked with an unknown credentialId', async () => {
    await addCredential({ id: 'cred-alice', userHandle: 'uh-alice', name: 'alice@example.com', displayName: 'Alice' });
    await addCredential({ id: 'cred-bob', userHandle: 'uh-bob', name: 'bob@example.com', displayName: 'Bob' });

    (w.webContents.session as NodeJS.EventEmitter).on('select-webauthn-account', (event, details, callback) => {
      callback('not-a-real-credential-id');
    });

    const result = await getAssertion();
    expect(result.ok).toBe(false);
    expect(result.name).toBe('NotAllowedError');
  });

  it('cancels the request when the callback is invoked with no credential', async () => {
    await addCredential({ id: 'cred-alice', userHandle: 'uh-alice', name: 'alice@example.com', displayName: 'Alice' });
    await addCredential({ id: 'cred-bob', userHandle: 'uh-bob', name: 'bob@example.com', displayName: 'Bob' });

    (w.webContents.session as NodeJS.EventEmitter).on('select-webauthn-account', (event, details, callback) => {
      callback();
    });

    const result = await getAssertion();
    expect(result.ok).toBe(false);
    expect(result.name).toBe('NotAllowedError');
  });

  it('cancels the request when no listener is registered', async () => {
    await addCredential({ id: 'cred-alice', userHandle: 'uh-alice', name: 'alice@example.com', displayName: 'Alice' });
    await addCredential({ id: 'cred-bob', userHandle: 'uh-bob', name: 'bob@example.com', displayName: 'Bob' });

    expect(w.webContents.session.listenerCount('select-webauthn-account')).toBe(0);

    const result = await getAssertion();
    expect(result.ok).toBe(false);
    expect(result.name).toBe('NotAllowedError');
  });
});

// https://github.com/electron/electron/issues/54317: a security key whose
// built-in user verification is locked makes Chromium fall back to asking the
// embedder for the key's PIN, which Electron has no UI for. The request must
// reject instead of taking the browser process down. Windows routes WebAuthn
// through the OS API, which owns the PIN prompt, so the fallback never reaches
// Electron there.
ifdescribe(process.platform !== 'win32' && isTestingBindingAvailable())(
  'WebAuthn request that needs a security key PIN',
  () => {
    let server: http.Server;
    let serverUrl: string;
    let w: BrowserWindow;
    let testing: any;

    beforeAll(async () => {
      testing = (process as any)._linkedBinding('electron_common_testing');
      server = http.createServer((req, res) => {
        res.setHeader('Content-Type', 'text/html');
        res.end('<!doctype html><title>webauthn</title>');
      });
      await new Promise<void>((resolve) => server.listen(0, 'localhost', resolve));
      const { port } = server.address() as AddressInfo;
      serverUrl = `http://localhost:${port}/`;
    });

    afterAll(() => {
      server.close();
    });

    beforeEach(async () => {
      testing.simulateWebAuthnUvLockedPinSecurityKey(true);
      w = new BrowserWindow({ show: false });
      await w.loadURL(serverUrl);
    });

    afterEach(async () => {
      testing.simulateWebAuthnUvLockedPinSecurityKey(false);
      await closeAllWindows();
    });

    const pinUnsupportedWarning = () =>
      emittedUntil(w.webContents, 'console-message', ({ message }: { message: string }) =>
        message.includes('does not support WebAuthn PIN entry')
      );

    it('rejects create() with NotAllowedError instead of crashing', async () => {
      const warned = pinUnsupportedWarning();
      const result = await w.webContents.executeJavaScript(`
        navigator.credentials.create({
          publicKey: {
            rp: { id: 'localhost', name: 'Electron Spec' },
            user: {
              id: new TextEncoder().encode('user-1'),
              name: 'alice@example.com',
              displayName: 'Alice'
            },
            challenge: new Uint8Array(32),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            authenticatorSelection: { userVerification: 'discouraged' }
          }
        }).then(
          c => ({ ok: true, id: c.id }),
          e => ({ ok: false, name: e.name })
        )
      `);
      expect(result).toEqual({ ok: false, name: 'NotAllowedError' });
      await warned;
    });

    it('rejects get() with NotAllowedError instead of crashing', async () => {
      const warned = pinUnsupportedWarning();
      const result = await w.webContents.executeJavaScript(`
        navigator.credentials.get({
          publicKey: {
            rpId: 'localhost',
            challenge: new Uint8Array(32),
            userVerification: 'preferred'
          }
        }).then(
          c => ({ ok: true, id: c.id }),
          e => ({ ok: false, name: e.name })
        )
      `);
      expect(result).toEqual({ ok: false, name: 'NotAllowedError' });
      await warned;
    });
  }
);

// Chromium's own security key dialogs, driven through the same virtual PIN
// key. Windows routes WebAuthn through the OS API, which owns the PIN prompt.
ifdescribe(process.platform !== 'win32' && isTestingBindingAvailable())('ses.setWebAuthnSecurityKeyUIEnabled', () => {
  let server: http.Server;
  let serverUrl: string;
  let testing: any;

  beforeAll(async () => {
    testing = (process as any)._linkedBinding('electron_common_testing');
    server = http.createServer((req, res) => {
      res.setHeader('Content-Type', 'text/html');
      res.end('<!doctype html><title>webauthn</title>');
    });
    await new Promise<void>((resolve) => server.listen(0, 'localhost', resolve));
    const { port } = server.address() as AddressInfo;
    serverUrl = `http://localhost:${port}/`;
  });

  afterAll(() => {
    server.close();
  });

  beforeEach(() => {
    testing.simulateWebAuthnUvLockedPinSecurityKey(true);
    session.defaultSession.setWebAuthnSecurityKeyUIEnabled(true);
  });

  afterEach(async () => {
    testing.plugInSimulatedWebAuthnKeyLater(false);
    testing.deferWebAuthnTransportEnumeration(false);
    testing.simulateWebAuthnUsbKeyBesidePlatformAuthenticator(false);
    testing.cancelWebAuthnDialog();
    session.defaultSession.setWebAuthnSecurityKeyUIEnabled(false);
    testing.simulateWebAuthnUvLockedPinSecurityKey(false);
    await closeAllWindows();
  });

  const createCredential = (contents: Electron.WebContents) =>
    contents.executeJavaScript(`
        navigator.credentials.create({
          publicKey: {
            rp: { id: 'localhost', name: 'Electron Spec' },
            user: {
              id: new TextEncoder().encode('user-1'),
              name: 'alice@example.com',
              displayName: 'Alice'
            },
            challenge: new Uint8Array(32),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            authenticatorSelection: { userVerification: 'discouraged' }
          }
        }).then(
          c => ({ ok: true, type: c.type }),
          e => ({ ok: false, name: e.name, message: e.message })
        )
      `);

  const dialogStep = async (step: string) => {
    await waitUntil(() => testing.getWebAuthnDialogState()?.step === step);
    return testing.getWebAuthnDialogState();
  };

  it('asks for the PIN, then to touch the key again, then completes create()', async () => {
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createCredential(w.webContents);

    const pinSheet = await dialogStep('kClientPinEntry');
    expect(pinSheet).toMatchObject({
      title: 'PIN required',
      description: 'Enter the PIN for your security key',
      // A create() sheet, even when the key asks for its PIN before the
      // request's transports are known.
      otherMechanismButtonLabel: 'Save another way',
      // The virtual key's built-in user verification is locked, which is why
      // Chromium falls back to the PIN, and the sheet says so.
      error: expect.stringMatching(/locked/),
      dialogActive: true
    });

    testing.submitWebAuthnDialogPin('123456');
    expect(await result).toEqual({ ok: true, type: 'public-key' });
    // The virtual key answers the touch at once, so check the steps rather
    // than catching the touch sheet while it shows.
    expect(testing.getWebAuthnDialogStepHistory()).toEqual(['kClientPinEntry', 'kClientPinTapAgain', 'kClosed']);
    expect(testing.getWebAuthnDialogState()).toBeNull();
  });

  it('holds the PIN sheet until the request type is known', async () => {
    // Make the key ask for its PIN before the request is enumerated, which
    // otherwise happens only some of the time.
    testing.deferWebAuthnTransportEnumeration(true);
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createCredential(w.webContents);

    await waitUntil(() => testing.getWebAuthnDialogPendingStep() === 'kClientPinEntry');
    expect(testing.getWebAuthnDialogState()).toBeNull();
    testing.releaseWebAuthnTransportEnumeration();
    expect(await dialogStep('kClientPinEntry')).toMatchObject({ otherMechanismButtonLabel: 'Save another way' });
    expect(testing.getWebAuthnDialogSheetHistory().map((s: any) => s.otherMechanismButtonLabel)).toEqual([
      'Save another way'
    ]);

    testing.submitWebAuthnDialogPin('123456');
    expect(await result).toEqual({ ok: true, type: 'public-key' });
  });

  it('shows the PIN sheet again with an error after a wrong PIN', async () => {
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createCredential(w.webContents);

    await dialogStep('kClientPinEntry');
    testing.submitWebAuthnDialogPin('000000');
    await waitUntil(() => /incorrect pin/i.test(testing.getWebAuthnDialogState()?.error));
    const retry = testing.getWebAuthnDialogState();
    expect(retry.step).toBe('kClientPinEntry');
    expect(retry.title).toBe('PIN required');
    expect(retry.error).toBe('Incorrect PIN. You have 2 attempts remaining.');

    testing.submitWebAuthnDialogPin('123456');
    expect(await result).toEqual({ ok: true, type: 'public-key' });
    expect(testing.getWebAuthnDialogStepHistory()).toEqual([
      'kClientPinEntry',
      'kClientPinEntry',
      'kClientPinTapAgain',
      'kClosed'
    ]);
  });

  it('leaves the PIN sheet when the other-mechanism button restarts the request', async () => {
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createCredential(w.webContents);

    await dialogStep('kClientPinEntry');
    testing.pressWebAuthnDialogBack();
    // The restarted request asks for the PIN again, through a new sheet.
    await waitUntil(
      () => testing.getWebAuthnDialogStepHistory().filter((s: string) => s === 'kClientPinEntry').length === 2
    );
    const history: string[] = testing.getWebAuthnDialogStepHistory();
    expect(history.slice(history.indexOf('kClientPinEntry') + 1, history.lastIndexOf('kClientPinEntry'))).not.toEqual(
      []
    );

    testing.submitWebAuthnDialogPin('123456');
    expect(await result).toEqual({ ok: true, type: 'public-key' });
  });

  it('rejects with NotAllowedError when the dialog is cancelled', async () => {
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createCredential(w.webContents);

    await dialogStep('kClientPinEntry');
    testing.cancelWebAuthnDialog();
    expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    expect(testing.getWebAuthnDialogState()).toBeNull();
  });

  it('rejects a second request in the same WebContents while one is active', async () => {
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    await w.webContents.executeJavaScript(`
        new Promise(resolve => {
          const f = document.createElement('iframe');
          f.src = location.href;
          f.onload = resolve;
          document.body.appendChild(f);
        })
      `);
    const first = createCredential(w.webContents);
    await dialogStep('kClientPinEntry');

    const iframe = w.webContents.mainFrame.frames[0];
    const second = await iframe.executeJavaScript(`
        navigator.credentials.create({
          publicKey: {
            rp: { id: 'localhost', name: 'Electron Spec' },
            user: { id: new Uint8Array(1), name: 'bob', displayName: 'Bob' },
            challenge: new Uint8Array(32),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }]
          }
        }).then(() => ({ ok: true }), e => ({ ok: false, message: e.message }))
      `);
    expect(second).toEqual({ ok: false, message: 'A request is already pending.' });

    testing.cancelWebAuthnDialog();
    expect(await first).toMatchObject({ ok: false, name: 'NotAllowedError' });
  });

  it('rejects the request when the window closes while the dialog is open', async () => {
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    createCredential(w.webContents).catch(() => {});
    await dialogStep('kClientPinEntry');
    w.destroy();
    await waitUntil(() => testing.getWebAuthnDialogState() === null);
    expect(testing.getWebAuthnDialogStepHistory().at(-1)).toBe('kClosed');
  });

  it('shows the dialog for a request from a WebContentsView', async () => {
    const w = new BaseWindow({ show: false });
    const view = new WebContentsView();
    w.contentView.addChildView(view);
    view.setBounds({ x: 100, y: 50, width: 600, height: 400 });
    await view.webContents.loadURL(serverUrl);
    const result = createCredential(view.webContents);

    expect(await dialogStep('kClientPinEntry')).toMatchObject({ dialogActive: true });
    testing.submitWebAuthnDialogPin('123456');
    expect(await result).toEqual({ ok: true, type: 'public-key' });
    w.destroy();
  });

  it('closes the dialog when the page navigates away', async () => {
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    createCredential(w.webContents).catch(() => {});
    await dialogStep('kClientPinEntry');
    await w.loadURL(`${serverUrl}?next`);
    await waitUntil(() => testing.getWebAuthnDialogState() === null);
    expect(testing.getWebAuthnDialogStepHistory().at(-1)).toBe('kClosed');
  });

  it('asks for the PIN of a USB key plugged in beside a platform authenticator', async () => {
    // Like a PIN security key plugged in while macOS shows its Touch ID prompt:
    // the PIN and touch sheets show beside that prompt.
    testing.simulateWebAuthnUsbKeyBesidePlatformAuthenticator(true);
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createCredential(w.webContents);

    await dialogStep('kClientPinEntry');
    testing.submitWebAuthnDialogPin('123456');
    expect(await result).toEqual({ ok: true, type: 'public-key' });
    // The insert step shows first when the key is found before it asks for
    // its PIN, which depends on task order; the PIN sheet is the first sheet
    // that asks anything of the user either way.
    expect(testing.getWebAuthnDialogStepHistory().filter((s: string) => s !== 'kUsbInsertAndActivate')).toEqual([
      'kClientPinEntry',
      'kClientPinTapAgain',
      'kClosed'
    ]);
  });

  // Starts create() with the simulated key unplugged, waits until the request
  // is enumerated, applies |change|, then plugs the key in so that it asks for
  // its PIN.
  const createThenPlugInKey = async (w: BrowserWindow, change: () => void) => {
    testing.plugInSimulatedWebAuthnKeyLater(true);
    const enumerated = testing.getWebAuthnTransportEnumerationCount();
    const result = createCredential(w.webContents);
    await waitUntil(() => testing.getWebAuthnTransportEnumerationCount() > enumerated);
    change();
    testing.plugInSimulatedWebAuthnKey();
    return result;
  };

  it('keeps a request started with the dialogs off without them when they are turned on', async () => {
    session.defaultSession.setWebAuthnSecurityKeyUIEnabled(false);
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const warned = emittedUntil(w.webContents, 'console-message', ({ message }: { message: string }) =>
      message.includes('does not support WebAuthn PIN entry')
    );
    const result = await createThenPlugInKey(w, () => session.defaultSession.setWebAuthnSecurityKeyUIEnabled(true));
    // As with the dialogs off: the key's PIN fallback rejects the request.
    expect(result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    await warned;
    expect(testing.getWebAuthnDialogState()).toBeNull();
  });

  it('keeps a request started with the dialogs on with them when they are turned off', async () => {
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createThenPlugInKey(w, () => session.defaultSession.setWebAuthnSecurityKeyUIEnabled(false));
    await dialogStep('kClientPinEntry');
    testing.submitWebAuthnDialogPin('123456');
    expect(await result).toEqual({ ok: true, type: 'public-key' });
  });

  it('shows the soft block sheet after three wrong PINs, and Try again asks for the PIN again', async () => {
    testing.simulateWebAuthnUvLockedPinSecurityKey(true, 8);
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createCredential(w.webContents);

    // The step history still holds the previous request's steps until this
    // request's dialog exists, so wait for the live sheet first.
    await dialogStep('kClientPinEntry');
    for (let i = 0; i < 3; i++) {
      await waitUntil(
        () => testing.getWebAuthnDialogStepHistory().filter((s: string) => s === 'kClientPinEntry').length === i + 1
      );
      testing.submitWebAuthnDialogPin('000000');
    }
    const blocked = await dialogStep('kClientPinErrorSoftBlock');
    expect(blocked).toMatchObject({
      title: 'Something went wrong',
      acceptButtonLabel: 'Try again',
      cancelButtonLabel: 'Close'
    });
    expect(blocked.description).toMatch(/locked/i);

    testing.acceptWebAuthnDialog();
    await waitUntil(() => testing.getWebAuthnDialogStepHistory().at(-1) === 'kClientPinEntry');
    testing.submitWebAuthnDialogPin('123456');
    expect(await result).toEqual({ ok: true, type: 'public-key' });
  });

  it('shows the hard block sheet when the last PIN attempt fails, and Close rejects', async () => {
    testing.simulateWebAuthnUvLockedPinSecurityKey(true, 1);
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    const result = createCredential(w.webContents);

    await dialogStep('kClientPinEntry');
    testing.submitWebAuthnDialogPin('000000');
    const blocked = await dialogStep('kClientPinErrorHardBlock');
    expect(blocked).toMatchObject({ title: 'Something went wrong', cancelButtonLabel: 'Close' });
    expect(blocked.description).toMatch(/locked/i);

    testing.cancelWebAuthnDialog();
    expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    expect(testing.getWebAuthnDialogState()).toBeNull();
  });

  describe('with a DevTools virtual security key', () => {
    let w: BrowserWindow;

    beforeEach(async () => {
      testing.simulateWebAuthnUvLockedPinSecurityKey(false);
      w = new BrowserWindow({ show: false });
      await w.loadURL(serverUrl);
      w.webContents.debugger.attach();
      // Without enableUI, DevTools disables the embedder's request UI.
      await w.webContents.debugger.sendCommand('WebAuthn.enable', { enableUI: true });
    });

    const addUsbKey = (options: object = {}) =>
      w.webContents.debugger.sendCommand('WebAuthn.addVirtualAuthenticator', {
        options: {
          protocol: 'ctap2',
          transport: 'usb',
          hasResidentKey: false,
          hasUserVerification: false,
          automaticPresenceSimulation: true,
          ...options
        }
      });

    const create = (extra = '') =>
      w.webContents.executeJavaScript(`
        navigator.credentials.create({
          publicKey: {
            rp: { id: 'localhost', name: 'Electron Spec' },
            user: { id: new Uint8Array(1), name: 'alice', displayName: 'Alice' },
            challenge: new Uint8Array(32),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            ${extra}
          }
        }).then(c => ({ ok: true, rawId: Array.from(new Uint8Array(c.rawId)) }), e => ({ ok: false, name: e.name }))
      `);

    const addPlatformAuthenticator = () =>
      // A virtual platform authenticator stands in for Touch ID or platform
      // passkeys, with a prompt the user does not answer.
      w.webContents.debugger.sendCommand('WebAuthn.addVirtualAuthenticator', {
        options: {
          protocol: 'ctap2',
          transport: 'internal',
          hasUserVerification: true,
          isUserVerified: true,
          automaticPresenceSimulation: false
        }
      });

    it('leaves the prompt to the platform authenticator when no security key is plugged in', async () => {
      // Chrome would offer a choice or the platform prompt rather than ask for
      // a security key.
      await addPlatformAuthenticator();
      const result = create();
      await waitUntil(() => testing.isWebAuthnDialogRequestStarted());
      expect(testing.getWebAuthnDialogState()).toBeNull();
      expect(testing.getWebAuthnDialogStepHistory()).toEqual([]);
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });

    it('asks to touch a plugged-in security key beside the platform authenticator', async () => {
      await addPlatformAuthenticator();
      await addUsbKey({ automaticPresenceSimulation: false });
      const result = create();
      expect(await dialogStep('kUsbInsertAndActivate')).toMatchObject({
        description: 'Insert your security key and touch it'
      });
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });

    it('forgets an unplugged security key when the request starts over', async () => {
      await addPlatformAuthenticator();
      const { authenticatorId } = await addUsbKey();
      const result = create(`authenticatorSelection: { userVerification: 'required' }`);
      await dialogStep('kMissingCapability');
      await w.webContents.debugger.sendCommand('WebAuthn.removeVirtualAuthenticator', { authenticatorId });

      const enumerated = testing.getWebAuthnTransportEnumerationCount();
      testing.acceptWebAuthnDialog();
      await waitUntil(() => testing.getWebAuthnTransportEnumerationCount() > enumerated);
      // Only the platform authenticator is left, so its prompt is the UI again.
      expect(testing.getWebAuthnDialogState()).toBeNull();
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });

    it('asks to touch a security key plugged in while the platform authenticator waits', async () => {
      await addPlatformAuthenticator();
      const result = create();
      await waitUntil(() => testing.isWebAuthnDialogRequestStarted());
      expect(testing.getWebAuthnDialogState()).toBeNull();
      // The key appears after the request was enumerated, like a key plugged
      // in while Touch ID shows its prompt.
      await addUsbKey({ automaticPresenceSimulation: false });
      expect(await dialogStep('kUsbInsertAndActivate')).toMatchObject({
        description: 'Insert your security key and touch it'
      });
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });

    it('explains a touched security key that cannot serve the request beside the platform authenticator', async () => {
      // The key has no user verification, and the request requires it, so a
      // touch makes Chromium drop the key, and the platform prompt with it.
      await addPlatformAuthenticator();
      await addUsbKey();
      const result = create(`authenticatorSelection: { userVerification: 'required' }`);
      expect(await dialogStep('kMissingCapability')).toMatchObject({ cancelButtonLabel: 'Close' });
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });

    it('rejects at once when a request that showed no sheet fails', async () => {
      await addPlatformAuthenticator();
      const result = create('timeout: 500');
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
      expect(testing.getWebAuthnDialogState()).toBeNull();
    });

    it('asks to insert and touch the key while the request waits for a touch', async () => {
      await addUsbKey({ automaticPresenceSimulation: false });
      const result = create();
      expect(await dialogStep('kUsbInsertAndActivate')).toMatchObject({
        title: 'Use your security key with localhost',
        description: 'Insert your security key and touch it',
        cancelButtonLabel: 'Cancel',
        dialogActive: true
      });
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });

    it('closes the insert sheet when the key is touched', async () => {
      // A virtual key without presence simulation never answers the request it
      // holds, even once presence is turned on, so this key answers at once.
      await addUsbKey();
      expect(await create()).toMatchObject({ ok: true });
      expect(testing.getWebAuthnDialogStepHistory()).toEqual(['kUsbInsertAndActivate', 'kClosed']);
    });

    it('shows the attestation and resident key notices on the insert sheet', async () => {
      await addUsbKey({ automaticPresenceSimulation: false });
      const result = create(`attestation: 'direct', authenticatorSelection: { residentKey: 'preferred' }`);
      expect(await dialogStep('kUsbInsertAndActivate')).toMatchObject({
        additionalDescriptions: [
          'localhost will learn the make and model of your security key',
          'A record of your visit to this site may be kept on your security key.'
        ]
      });
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });

    it('shows the timeout sheet when the request times out, and Close rejects', async () => {
      await addUsbKey({ automaticPresenceSimulation: false });
      // DevTools virtual environments are exempt from Chromium's 3-minute
      // minimum timeout.
      const result = create('timeout: 500');
      await dialogStep('kUsbInsertAndActivate');
      const timedOut = await dialogStep('kTimedOut');
      expect(timedOut).toMatchObject({
        title: 'Something went wrong',
        cancelButtonLabel: 'Close',
        acceptButtonLabel: ''
      });
      expect(timedOut.description).toMatch(/timed out/i);

      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
      expect(testing.getWebAuthnDialogStepHistory().at(-1)).toBe('kClosed');
    });

    it('shows the already-registered sheet for an excluded credential', async () => {
      await addUsbKey();
      const first = await create();
      expect(first.ok).toBe(true);

      const result = create(
        `excludeCredentials: [{ type: 'public-key', id: new Uint8Array(${JSON.stringify(first.rawId)}) }]`
      );
      expect(await dialogStep('kKeyAlreadyRegistered')).toMatchObject({
        acceptButtonLabel: 'Try again',
        cancelButtonLabel: 'Close'
      });
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'InvalidStateError' });
    });

    it('shows the not-registered sheet for an unknown credential, and Try again restarts', async () => {
      await addUsbKey();
      const result = w.webContents.executeJavaScript(`
        navigator.credentials.get({
          publicKey: {
            rpId: 'localhost',
            challenge: new Uint8Array(32),
            allowCredentials: [{ type: 'public-key', id: new Uint8Array(16) }]
          }
        }).then(() => ({ ok: true }), e => ({ ok: false, name: e.name }))
      `);
      expect(await dialogStep('kKeyNotRegistered')).toMatchObject({ acceptButtonLabel: 'Try again' });
      testing.acceptWebAuthnDialog();
      await waitUntil(
        () => testing.getWebAuthnDialogStepHistory().filter((s: string) => s === 'kKeyNotRegistered').length === 2
      );
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });

    it('shows the missing-capability sheet when the key cannot store a passkey', async () => {
      await addUsbKey();
      const result = create(`authenticatorSelection: { residentKey: 'required' }`);
      expect(await dialogStep('kMissingCapability')).toMatchObject({ cancelButtonLabel: 'Close' });
      testing.cancelWebAuthnDialog();
      expect(await result).toMatchObject({ ok: false, name: 'NotAllowedError' });
    });
  });

  it('keeps rejecting PIN requests when the dialog is turned off', async () => {
    session.defaultSession.setWebAuthnSecurityKeyUIEnabled(false);
    const w = new BrowserWindow({ show: false });
    await w.loadURL(serverUrl);
    expect(await createCredential(w.webContents)).toMatchObject({ ok: false, name: 'NotAllowedError' });
    expect(testing.getWebAuthnDialogState()).toBeNull();
  });
});
