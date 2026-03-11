# opentunnel

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

**⚠️ Experimental / Personal Use Project**

This is an **experimental**, **personal** reimplementation of a client for PPP+TLS VPN tunnel services (compatible with Fortinet gateways), written in Rust.

It is heavily inspired by, and based entirely on the work of the [`openfortivpn`](https://github.com/adrienverge/openfortivpn) project. This is not a fork of the original C codebase, but a **clean-room-inspired rewrite in Rust** with a specific, narrow focus.

### 🎯 Project Goal

The primary goal of this project is to explore and implement **SAML (Single Sign-On) login** for TLS VPNs in a Rust environment. It serves as a personal learning and utility tool.

Given its experimental nature, it **does not** aim for full feature parity with `openfortivpn`. The scope is currently limited to core functionality needed for SAML-based authentication (it ~~barely~~ works).

Future work could be:

- Rewrite in a Rust-way (making use of utilities like Drop impl).
- Abstract provider support (additional providers).
- Implement additional options to allow connection via NetworkManager.

### ✨ Current Features

- Basic TLS tunnel establishment to a Fortinet gateway.
- SAML login flow support (similar to `openfortivpn`'s `--saml-login`).
- Spawning and managing a `pppd` process for the tunnel interface.
- Minimal configuration parsing (host, port, realm, etc.).

### 🚧 Limitations & Missing Features

Compared to the mature `openfortivpn`, this client currently lacks:

- Full certificate-based authentication (user cert/key).
- Smartcard (PKCS#11) support.
- `--cookie-on-stdin` functionality.
- Additional options.
- Extensive platform testing (primarily developed/tested on Linux).

### 🙏 Acknowledgements

This project would not exist without the incredible work of the openfortivpn community. All credit for the protocol logic, VPN mechanics, and original inspiration goes to Adrien Vergé and all contributors of openfortivpn. The same licenses apply to this project (in respect to the original license) and are replicated in this repository and will be maintained that way for the project life (unless in case of any future rewrites, of course).
