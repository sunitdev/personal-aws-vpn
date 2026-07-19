import { createCdkApp } from '../src/app.js';
import { loadVpnConfig } from '../src/config.js';

const clientPublicKey = process.env.VPN_CLIENT_PUBLIC_KEY ?? '';
if (clientPublicKey === '') {
  throw new Error(
    'VPN_CLIENT_PUBLIC_KEY must be set to the generated client WireGuard public key before synthesis.',
  );
}
if (!/^[A-Za-z0-9+/]{43}=$/.test(clientPublicKey)) {
  throw new Error('VPN_CLIENT_PUBLIC_KEY must be a WireGuard public key.');
}

createCdkApp(loadVpnConfig(), clientPublicKey);
