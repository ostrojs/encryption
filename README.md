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

## Encrypting values

Create an `Encrypter` with a 16-byte key for AES-128-CBC or a 32-byte key for AES-256-CBC. The payload contains a random IV, encrypted value and cipher marker.

```ts
const encrypter = new Encrypter(process.env.APP_KEY!, 'AES-256-CBC');
const token = encrypter.encrypt({ userId: 42, purpose: 'invite' });
const value = encrypter.decrypt<{ userId: number; purpose: string }>(token);

const textToken = encrypter.encryptString('one-time-code');
const code = encrypter.decrypt<string>(textToken, false);
```

Invalid or malformed payloads raise `DecryptException`. Keep keys outside source control and rotate them through the application secret-management workflow.

## Hashing

`HashManager` resolves the configured `bcrypt` or `crypto` driver. Use `make`, `check`, `info` and `needsRehash` through the manager so the configured driver remains replaceable.

```ts
const hash = hashing.make(password);
if (!hashing.check(passwordAttempt, hash)) throw new Error('Invalid credentials');
if (hashing.needsRehash(hash)) await user.updatePassword(hashing.make(passwordAttempt));
```

