<div align="center">
  <h1>OstroJS Framework</h1>
  
</div>
<br />

<div align="center">
  <h3>OstroJS Encryption</h3>
  <p>Encryption Module for OstroJS</p>
</div>

<br />

<div align="center">

![][javascript-image] [![license-image]][license-url] [![nodejs-image]][npm-url]

</div>

<div align="center">
  <h3>
    <a href="https://ostrojs.com">
      Website
    </a>
   
  </h3>
</div>

 
[javascript-image]: https://img.shields.io/badge/JS-javascript-green
[javascript-url]:  "javascript"

[nodejs-image]: https://img.shields.io/badge/node-%3E%3D%2012.0.0-green
[npm-url]: https://npmjs.org/package/@ostro/encryption "npm"

[license-image]: https://img.shields.io/github/license/ostrojs/encryption
[license-url]: LICENSE.md "license"
## TypeScript usage

`@ostro/encryption` exposes the `Encrypter` class. Use a 32-character `APP_KEY` with the AES-256-CBC cipher. Generate a new key in an OstroJS application with:

```bash
node assistant key:generate
```

Create the encrypter from your application configuration and use `encrypt` for JSON-compatible values:

```ts
import Encrypter from '@ostro/encryption/encrypter';

const crypt = new Encrypter(process.env.APP_KEY!, 'AES-256-CBC');
const payload = crypt.encrypt({ userId: 42, role: 'editor' });
const value = crypt.decrypt<{ userId: number; role: string }>(payload);
```

Use the string helpers when the plaintext must stay a string. `encryptString` skips JSON serialization and `decrypt` receives `false` as its second argument:

```ts
const token = crypt.encryptString('invite-token');
const plaintext = crypt.decrypt<string>(token, false);
```

Rotate `APP_KEY` only with a migration plan for existing ciphertext. Values encrypted with the old key cannot be decrypted after a blind replacement, so re-encrypt data before removing the old key.
