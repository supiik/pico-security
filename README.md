# @supiik/pico-security

Bezpečnostné jadro aquaria a admin aplikácií produktov. Zdrojový TypeScript bez závislostí – používa ho frontend (Vite)
aj backend (Lambda, Node 22). UI je v `@supiik/pico-ui`.

| Import | Obsah |
|---|---|
| `@supiik/pico-security/oidc` | prihlásenie cez Cognito (authorization code + PKCE, obnovenie tokenu); `name` oddelí dve prihlásenia v jednej aplikácii (terrarium: zákazník + podpora), `hasPendingLogin()` |
| `@supiik/pico-security/apps` | register aplikácií z aquaria, `canOpen` (kto kam smie), `switchable` (prepínač) |
| `@supiik/pico-security/auth` | backend (Lambda): operátor z tokenu, skupiny, `actionsOf`/`can` |
| `@supiik/pico-security/contract` | kontrakt s rozcestníkom: `CustomerSummary`, `ProductStats`, `ProvisionInput/Result`, `Action`, `Operator` |
| `@supiik/pico-security/mock` | **len lokálny vývoj** (`npm run dev:mock`): `makeMockOidc` (prihlásenie bez prihlasovacej stránky, ukážkové účty a `setMockRole`), `installMockFetch` (odpovede na `https://*.mock` z funkcií v prehliadači), nepodpísaný `mockToken`, `lambdaRoute` (Lambda za HTTP API ako ukážkový server), `adminMockRoles`, `memoryDocumentClient` (DynamoDB Document Client v pamäti). Aplikácia ho zapína len pri `VITE_MOCK`; produkčný build ho vynechá (`sideEffects: false`) a aplikácia to overuje testom (v `dist/` nesmie byť „pico-mock“). |

## Použitie

```bash
npm i git+https://github.com/supiik/pico-security.git#<commit>
```

## Zmeny

Zmena → test (`npm test`, `npm run typecheck`) → nová verzia v `package.json` → commit (s `dist/`) → v aplikáciách
`npm i git+https://github.com/supiik/pico-security.git#<commit>`. Zmena kontraktu alebo pravidiel prístupu musí prejsť do všetkých aplikácií naraz.
