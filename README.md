<p align="center">
<img src="https://github.com/user-attachments/assets/89be835b-ff96-46df-94c7-ae2d176615e3" />
</p>

<br/>

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/brand-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="warpgate-web/public/assets/brand.svg">
  <img alt="Shows a black logo in light color mode and a white one in dark color mode." src=".github/readme/brand-dark.svg">
</picture>
</p>

<br/>
<p align="center">
<a href="https://github.com/warp-tech/warpgate/releases/latest"><img alt="GitHub All Releases" src="https://img.shields.io/github/downloads/warp-tech/warpgate/total.svg?label=DOWNLOADS&logo=github&style=for-the-badge&color=8f8"></a> &nbsp; <a href="https://nightly.link/warp-tech/warpgate/workflows/build/main"><img src="https://shields.io/badge/-Nightly%20Builds-fa5?logo=hackthebox&logoColor=444&style=for-the-badge"/></a> &nbsp; <a href="https://discord.gg/Vn7BjmzhtF"><img alt="Discord" src="https://img.shields.io/discord/1280890060195233934?style=for-the-badge&color=acc&logo=discord&logoColor=white&label=Discord"></a> &nbsp; <a href="https://warpgate.null.page/docs/"><img alt="Docs" src="https://shields.io/badge/-DOCUMENTATION-fa5?logo=gitbook&style=for-the-badge&color=26a"></a>


</p>


<p align="center">
  <a href="https://ko-fi.com/J3J8KWTF">
    <img src="https://cdn.ko-fi.com/cdn/kofi3.png?v=2" width="150">
  </a>
</p>

---

Warpgate is a smart & fully transparent SSH, HTTPS, Kubernetes, MySQL, PostgreSQL, RDP and VNC bastion host that doesn't require a client app or an SSH wrapper.

* Set it up in your DMZ, add user accounts and easily assign them to specific hosts and URLs within the network.
* Warpgate will record every session for you to view (live) and replay later through a built-in admin web UI.
* Browser-based SSH, RDP and VNC access is built in; native clients continue to work.
* Not a jump host - forwards connection straight to the target in a way that's fully transparent to the client.
* Native 2FA and SSO support (TOTP & OpenID Connect)
* Built-in brute-force protection with IP blocking and user lockout
* Single binary with no dependencies.
* Written in 100% safe Rust.

<p align="center" style="margin: 30px 0 10px">Supported by: </p>
<p align="center" style="margin: 0 0 30px">
<a href="https://floss.fund"><img src="https://floss.fund/static/badge.svg" alt="FLOSS/fund badge" /></a>
</p>


## Running this fork

```bash
cp .env.example .env    # then set WARPGATE_ADMIN_PASSWORD in it (first run only)
docker compose up
```

It builds the image from this working tree, runs first-time setup if `./data`
has no config yet, and starts the gateway — no host toolchain and no separate
setup step.

| | |
|---|---|
| Admin UI | <https://localhost:8888/@warpgate/admin> |
| Portal | <https://localhost:8888/@warpgate> |
| SSH | `localhost:2222` |
| MySQL | `localhost:33306` |

The TLS certificate is self-signed on first run, so the browser warns once.

**The first run needs `WARPGATE_ADMIN_PASSWORD`.** The runtime image is
Google Distroless since upstream #2705 and has no shell, so the old entrypoint
script that generated a password and printed it to the log is gone. First-run
setup is now Warpgate's own `unattended-setup --if-config-exists=skip`, run by a
one-shot `setup` service that the gateway waits for. Without the variable, setup
refuses and the gateway does not start. An empty value is refused too, rather
than creating an admin account with an empty password. Once `./data` holds a
config the variable is never read again, and you can remove it from `.env`.

On Linux hosts the container runs as uid 1000, and Docker creates a missing
`./data` owned by root, so setup fails with a permission error. Create it first
with `sudo mkdir -p data && sudo chown 1000:1000 data`, or build for your own uid
with `docker compose build --build-arg USER_ID=$(id -u)`.

`external_host` is unset by default and that is deliberate. Warpgate scopes the
session cookie to it, so an external_host that does not match the address
people actually type means the browser discards every session cookie — the
sign-in page loads, takes a password, and returns you to the sign-in page.
Unset, cookies follow whatever host the request arrived on, which works at
localhost, at a hostname and at an IP alike. Set it when you serve HTTP targets,
whose URLs are generated from it: edit `external_host` in `data/warpgate.yaml`
and run `docker compose restart warpgate`. (The `WARPGATE_EXTERNAL_HOST`
variable is gone: without a shell, compose cannot pass `--external-host` only
when it is set.)

Other Warpgate commands go through the same image, skipping the setup service:
`docker compose run --rm --no-deps warpgate check`, or `recover-access`.

For reviewing UI changes, [`docker/docker-compose.dev.yml`](docker/docker-compose.dev.yml)
rebuilds the frontend in seconds instead of rebuilding the image.

## Getting started & downloads

* See the [Getting started](https://warpgate.null.page/getting-started/) docs page (or [Getting started on Docker](https://warpgate.null.page/getting-started-on-docker/)).
* [Release / beta binaries](https://github.com/warp-tech/warpgate/releases)
* [Nightly builds](https://nightly.link/warp-tech/warpgate/workflows/build/main)

## Documentation

Full documentation is available at [warpgate.null.page](https://warpgate.null.page/), including:
* [Login Protection](https://warpgate.null.page/login-protection/) - Configure brute-force protection
* [SSO](https://warpgate.null.page/sso/) - Single Sign-On with OpenID Connect
* [Tickets](https://warpgate.null.page/tickets/) - Temporary access credentials

For `warpgate.yaml` file options, see the [configuration schema](config-schema.json).
Setup-generated config files include a `yaml-language-server` schema reference for editor completion and validation.

## How is Warpgate different from a jump host / VPN / Teleport?

| Warpgate | SSH jump host | VPN | Teleport |
|-|-|-|-|
| ✅ **Precise 1:1 assignment between users and services** | (Usually) full access to the network behind the jump host | (Usually) full access to the network | ✅ **Precise 1:1 assignment between users and services** |
| ✅ **No custom client needed** | Jump host config needed | ✅ **No custom client needed** | Custom client required |
| ✅ **2FA out of the box** | 🟡 2FA possible with additional PAM plugins | 🟡 Depends on the provider | ✅ **2FA out of the box** |
| ✅ **SSO out of the box** | 🟡 SSO possible with additional PAM plugins | 🟡 Depends on the provider | Paid |
| ✅ **Command-level audit** | 🟡 Connection-level audit on the jump host, no secure audit on the target if root access is given | No secure audit on the target if root access is given | ✅ **Command-level audit** |
| ✅ **Full session recording** | No secure recording possible on the target if root access is given | No secure recording possible on the target if root access is given | ✅ **Full session recording** |
| ✅ **Non-interactive connections** | 🟡 Non-interactive connections are possible if the clients supports jump hosts natively | ✅ **Non-interactive connections** | Non-interactive connections require using an SSH client wrapper or running a tunnel |
| ✅ **Self-hosted, you own the data** | ✅ **Self-hosted, you own the data** | 🟡 Depends on the provider | SaaS |
| ✅ **Built-in brute-force protection** | 🟡 Requires fail2ban setup | 🟡 Depends on the provider | ✅ **Built-in brute-force protection** |

<center>
      <img width="783" alt="image" src="https://user-images.githubusercontent.com/161476/162640762-a91a2816-48c0-44d9-8b03-5b1e2cb42d51.png">
</center>

<table>
  <tr>
  <td>
    <img src="https://github.com/user-attachments/assets/c9a6a372-198e-4f46-ab86-8c420dc24bca">
  </td>
  <td>
    <img src="https://github.com/user-attachments/assets/a2166426-e865-4aba-9600-520954bcfe7f">
  </td>
  <td>
    <img src="https://github.com/user-attachments/assets/366a5afb-aa86-4902-9080-eb2f40bf162c">
  </td>
  </tr>
</table>

## Reporting security issues

Please use GitHub's [vulnerability reporting system](https://github.com/warp-tech/warpgate/security/policy).

## Project Status

Warpgate is being actively used in enterprise settings.

What's planned and being worked on next is tracked on the public [roadmap](https://github.com/orgs/warp-tech/projects/1/views/2).

## How it works

Warpgate is a service that you deploy on the bastion/DMZ host, which will accept SSH, HTTPS, Kubernetes, MySQL, PostgreSQL, RDP and VNC connections and provide an (optional) web admin UI.

Run `warpgate setup` to interactively generate a config file, including port bindings. See [Getting started](https://warpgate.null.page/getting-started/) for details.

It receives connections with specifically formatted credentials, authenticates the user locally, connects to the target itself, and then connects both parties together while (optionally) recording the session.

When connecting through HTTPS, Warpgate presents a selection of available targets, and will then proxy all traffic in a session to the selected target. You can switch between targets at any time.

You manage the target and user lists and assign them to each other through the admin UI, and the session history is stored in an SQLite database (default: in `/var/lib/warpgate`).

You can also use the admin web interface to view the live session list, review session recordings, logs and more.

## AI transparency disclosure

In late 2025, this project had started accepting AI-assisted contributions. Contributors are required to disclose AI use. I believe that by applying the same high quality standard to all PRs, whether AI-assisted or not, no sacrifice in quality or security needs to be made.

Since AI is a spectrum between braindead vibe bros and autocomplete users, I believe that being transparent about its use helps establish and limit the place of AI in this project.

Architectural and security decisions on this project are 100% human.

## Contributing / building from source

* You'll need Rust, NodeJS and NPM
* Clone the repo
* [Just](https://github.com/casey/just) is used to run tasks - install it: `cargo install just`
* Install the admin UI deps: `just npm install`
* Build the frontend: `just npm run build`
* Build Warpgate: `cargo build` (optionally `--release`)

The binary is in `target/{debug|release}`.

### Tech stack

* Rust 🦀
  * HTTP: `poem-web`
  * Database: SQLite via `sea-orm` + `sqlx`
  * SSH: `russh`
* Typescript
  * Svelte 5
  * Bootstrap

### Backend API

* Warpgate admin and user facing APIs use autogenerated OpenAPI schemas and SDKs. To update the SDKs after changing the query/response structures, run `just openapi-all`.
* The API documentation can be found at the following locations:
  * Click on your Profile (On the Warpgate Web UI) > Click on "API Tokens"
    * You will see links to the "User API" and "Admin API"
  * Alternatively, you can access the API pages by appending the following path to your Warpgate Web UI URL:
    * User API: `/@warpgate/api/playground` (Playground), `/@warpgate/api/openapi.json` (Schema)
    * Admin API: `/@warpgate/admin/api/playground` (Playground), `/@warpgate/admin/api/openapi.json` (Schema)
## Contributors ✨

Thanks goes to these wonderful people ([emoji key](https://allcontributors.org/docs/en/emoji-key)):

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Eugeny"><img src="https://avatars.githubusercontent.com/u/161476?v=4?s=100" width="100px;" alt="Eugeny"/><br /><sub><b>Eugeny</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=Eugeny" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://the-empire.systems/"><img src="https://avatars.githubusercontent.com/u/18178614?v=4?s=100" width="100px;" alt="Spencer Heywood"/><br /><sub><b>Spencer Heywood</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=heywoodlh" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/apiening"><img src="https://avatars.githubusercontent.com/u/2064875?v=4?s=100" width="100px;" alt="Andreas Piening"/><br /><sub><b>Andreas Piening</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=apiening" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Gurkengewuerz"><img src="https://avatars.githubusercontent.com/u/10966337?v=4?s=100" width="100px;" alt="Niklas"/><br /><sub><b>Niklas</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=Gurkengewuerz" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/notnooblord"><img src="https://avatars.githubusercontent.com/u/11678665?v=4?s=100" width="100px;" alt="Nooblord"/><br /><sub><b>Nooblord</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=notnooblord" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://shea.nz/"><img src="https://avatars.githubusercontent.com/u/51303984?v=4?s=100" width="100px;" alt="Shea Smith"/><br /><sub><b>Shea Smith</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=SheaSmith" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/samtoxie"><img src="https://avatars.githubusercontent.com/u/7732658?v=4?s=100" width="100px;" alt="samtoxie"/><br /><sub><b>samtoxie</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=samtoxie" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://p.foundation/"><img src="https://avatars.githubusercontent.com/u/80860929?v=4?s=100" width="100px;" alt="P Foundation"/><br /><sub><b>P Foundation</b></sub></a><br /><a href="#financial-pfoundation" title="Financial">💵</a></td>
      <td align="center" valign="top" width="14.28%"><a href="http://sixteenink.com"><img src="https://avatars.githubusercontent.com/u/1480236?v=4?s=100" width="100px;" alt="Skyler Lewis"/><br /><sub><b>Skyler Lewis</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=alairock" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="http://www.mohammednoureldin.com"><img src="https://avatars.githubusercontent.com/u/14913147?v=4?s=100" width="100px;" alt="Mohammed Noureldin"/><br /><sub><b>Mohammed Noureldin</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=MohammedNoureldin" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/mrmm"><img src="https://avatars.githubusercontent.com/u/796467?v=4?s=100" width="100px;" alt="Mourad Maatoug"/><br /><sub><b>Mourad Maatoug</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=mrmm" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="http://justinforlenza.dev"><img src="https://avatars.githubusercontent.com/u/11709872?v=4?s=100" width="100px;" alt="Justin"/><br /><sub><b>Justin</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=justinforlenza" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/liebermantodd"><img src="https://avatars.githubusercontent.com/u/12155811?v=4?s=100" width="100px;" alt="liebermantodd"/><br /><sub><b>liebermantodd</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=liebermantodd" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://blog.trieoflogs.com"><img src="https://avatars.githubusercontent.com/u/14965074?v=4?s=100" width="100px;" alt="Hariharan"/><br /><sub><b>Hariharan</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=cvhariharan" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/solidassassin"><img src="https://avatars.githubusercontent.com/u/47082246?v=4?s=100" width="100px;" alt="Rokas Krivaitis"/><br /><sub><b>Rokas Krivaitis</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=solidassassin" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/SachinMaharana"><img src="https://avatars.githubusercontent.com/u/8871040?v=4?s=100" width="100px;" alt="SachinMaharana"/><br /><sub><b>SachinMaharana</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=SachinMaharana" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/pandeysambhi"><img src="https://avatars.githubusercontent.com/u/48976443?v=4?s=100" width="100px;" alt="Sambhavi Pandey"/><br /><sub><b>Sambhavi Pandey</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=pandeysambhi" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/tieb62"><img src="https://avatars.githubusercontent.com/u/39233377?v=4?s=100" width="100px;" alt="Tina"/><br /><sub><b>Tina</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=tieb62" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://immanuwell.github.io"><img src="https://avatars.githubusercontent.com/u/122638311?v=4?s=100" width="100px;" alt="Immanuel Tikhonov"/><br /><sub><b>Immanuel Tikhonov</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=immanuwell" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/xTamasu"><img src="https://avatars.githubusercontent.com/u/20605096?v=4?s=100" width="100px;" alt="Lukas Klepper"/><br /><sub><b>Lukas Klepper</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=xTamasu" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/kamilkrzeminski"><img src="https://avatars.githubusercontent.com/u/6916757?v=4?s=100" width="100px;" alt="kamilkrzeminski"/><br /><sub><b>kamilkrzeminski</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=kamilkrzeminski" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/rjourdan04"><img src="https://avatars.githubusercontent.com/u/181946490?v=4?s=100" width="100px;" alt="rjourdan04"/><br /><sub><b>rjourdan04</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=rjourdan04" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/theharold"><img src="https://avatars.githubusercontent.com/u/19338240?v=4?s=100" width="100px;" alt="theharold"/><br /><sub><b>theharold</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=theharold" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/noammeltzer-ax"><img src="https://avatars.githubusercontent.com/u/240492416?v=4?s=100" width="100px;" alt="noammeltzer-ax"/><br /><sub><b>noammeltzer-ax</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=noammeltzer-ax" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/snvtac"><img src="https://avatars.githubusercontent.com/u/18233097?v=4?s=100" width="100px;" alt="Haoqian"/><br /><sub><b>Haoqian</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=snvtac" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/alistarle"><img src="https://avatars.githubusercontent.com/u/4499513?v=4?s=100" width="100px;" alt="Victor Coutellier"/><br /><sub><b>Victor Coutellier</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=alistarle" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Hexalyse"><img src="https://avatars.githubusercontent.com/u/4415295?v=4?s=100" width="100px;" alt="Hexalyse"/><br /><sub><b>Hexalyse</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=Hexalyse" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/LarsSven"><img src="https://avatars.githubusercontent.com/u/60571459?v=4?s=100" width="100px;" alt="Lars"/><br /><sub><b>Lars</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=LarsSven" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/basti-nis"><img src="https://avatars.githubusercontent.com/u/22980626?v=4?s=100" width="100px;" alt="basti-nis"/><br /><sub><b>basti-nis</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=basti-nis" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Chanta007"><img src="https://avatars.githubusercontent.com/u/105554003?v=4?s=100" width="100px;" alt="Chanta007"/><br /><sub><b>Chanta007</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=Chanta007" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/snkolev18"><img src="https://avatars.githubusercontent.com/u/56872319?v=4?s=100" width="100px;" alt="Stoyan Kolev"/><br /><sub><b>Stoyan Kolev</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=snkolev18" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/britbennett"><img src="https://avatars.githubusercontent.com/u/160669068?v=4?s=100" width="100px;" alt="britbennett"/><br /><sub><b>britbennett</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=britbennett" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/PokAhonTAS911"><img src="https://avatars.githubusercontent.com/u/208599324?v=4?s=100" width="100px;" alt="PokAhonTAS911"/><br /><sub><b>PokAhonTAS911</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=PokAhonTAS911" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://jwillmer.de"><img src="https://avatars.githubusercontent.com/u/1503577?v=4?s=100" width="100px;" alt="Jens Willmer"/><br /><sub><b>Jens Willmer</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=jwillmer" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/huguesgr"><img src="https://avatars.githubusercontent.com/u/6720382?v=4?s=100" width="100px;" alt="Hugues Granger"/><br /><sub><b>Hugues Granger</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=huguesgr" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/sravan-blitz"><img src="https://avatars.githubusercontent.com/u/279685696?v=4?s=100" width="100px;" alt="sravan-blitz"/><br /><sub><b>sravan-blitz</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=sravan-blitz" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/EdMcBane"><img src="https://avatars.githubusercontent.com/u/8511142?v=4?s=100" width="100px;" alt="Francesco Degrassi"/><br /><sub><b>Francesco Degrassi</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=EdMcBane" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="http://betterspace.top"><img src="https://avatars.githubusercontent.com/u/141388234?v=4?s=100" width="100px;" alt="Yuzhong Zhang"/><br /><sub><b>Yuzhong Zhang</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=BetterAndBetterII" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://fergusean.com"><img src="https://avatars.githubusercontent.com/u/1029297?v=4?s=100" width="100px;" alt="Sean Ferguson"/><br /><sub><b>Sean Ferguson</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=fergusean" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/sthalbert"><img src="https://avatars.githubusercontent.com/u/79840652?v=4?s=100" width="100px;" alt="Steve ALBERT"/><br /><sub><b>Steve ALBERT</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=sthalbert" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/megative"><img src="https://avatars.githubusercontent.com/u/29413909?v=4?s=100" width="100px;" alt="Pavel K"/><br /><sub><b>Pavel K</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=megative" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/vitaly-sinev"><img src="https://avatars.githubusercontent.com/u/48276666?v=4?s=100" width="100px;" alt="vitaly-sinev"/><br /><sub><b>vitaly-sinev</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=vitaly-sinev" title="Code">💻</a></td>
    </tr>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="http://perdu.com"><img src="https://avatars.githubusercontent.com/u/854038?v=4?s=100" width="100px;" alt="Max:"/><br /><sub><b>Max:</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=askz" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Mac898"><img src="https://avatars.githubusercontent.com/u/9291773?v=4?s=100" width="100px;" alt="Mac Lim"/><br /><sub><b>Mac Lim</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=Mac898" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/impuls42"><img src="https://avatars.githubusercontent.com/u/74369328?v=4?s=100" width="100px;" alt="Alex K"/><br /><sub><b>Alex K</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=impuls42" title="Code">💻</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://unsungmoments.bearblog.dev"><img src="https://avatars.githubusercontent.com/u/65853605?v=4?s=100" width="100px;" alt="Boen"/><br /><sub><b>Boen</b></sub></a><br /><a href="https://github.com/warp-tech/warpgate/commits?author=boenshao" title="Code">💻</a></td>
    </tr>
  </tbody>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

This project follows the [all-contributors](https://github.com/all-contributors/all-contributors) specification. Contributions of any kind welcome!
