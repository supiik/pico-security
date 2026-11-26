# @supiik/pico-security

Bezpečnostné jadro aquaria a admin aplikácií produktov. Zdrojový TypeScript bez závislostí – používa ho frontend (Vite)
aj backend (Lambda, Node 22). UI je v `@supiik/pico-ui`.

| Import | Obsah |
|---|---|
| `@supiik/pico-security/oidc` | prihlásenie cez operátorský pool aquaria (authorization code + PKCE, obnovenie tokenu) |
| `@supiik/pico-security/apps` | register aplikácií z aquaria, `canOpen` (kto kam smie), `switchable` (prepínač) |
| `@supiik/pico-security/auth` | backend (Lambda): operátor z tokenu, skupiny, `actionsOf`/`can` |
| `@supiik/pico-security/contract` | kontrakt s rozcestníkom: `CustomerSummary`, `ProductStats`, `ProvisionInput/Result`, `Action`, `Operator` |

## Použitie

```bash
npm i github:supiik/pico-security#v0.1.0
```

## Zmeny

Zmena → test (`npm test`, `npm run typecheck`) → nová verzia v `package.json` → tag `vX.Y.Z` → v aplikáciách
`npm i github:supiik/pico-security#vX.Y.Z`. Zmena kontraktu alebo pravidiel prístupu musí prejsť do všetkých aplikácií naraz.
