# pico-security – pokyny pre Claude

Zdrojový balík `@supiik/pico-security`: bezpečnostné jadro aquaria a admin aplikácií. Jadro je bez závislostí (beží v prehliadači aj v Lambde/Cloud Run); voliteľná `peerDependency` `firebase` sa používa iba pre klientsky adaptér `./identity-firebase`.
Popis exportov v README.md. Komentáre v kóde po anglicky (MGT-ADR-INT-015; starší kód so slovenskými komentármi sa prepisuje pri zmene). UI je v `@supiik/pico-ui` – sem nepatrí.

- **Git commity po anglicky** (conventional commits). **Kľúče a heslá nikdy do gitu.**
- **Bezpečnosť je dôvod existencie:** `oidc.ts` (authorization code + PKCE bez tajomstva), `apps.ts` (`canOpen`) a `auth.ts`
  (skupiny → akcie, pri chybe vždy zamietnuť) sú jediná verzia pravidiel prístupu pre všetky aplikácie aj pre-token Lambdu aquaria.
  Neoslabuj ich; každá zmena s testom. Žiadne závislosti bez vážneho dôvodu (zmenšujú plochu útoku).
- **`contract.ts`** je kontrakt aquaria s admin aplikáciami (`/customers`, `/stats`, `/provision`) – polia len pridávaj.
- Zmena pravidiel alebo kontraktu musí prejsť do všetkých aplikácií naraz.
- `dist/` (JS z `src/`, `npm run build`, spúšťa ho aj `npm test`) je v gite zámerne: Node nespúšťa TypeScript z `node_modules`
  (syntéza CDK, skripty). Commituj `src/` a `dist/` spolu.
- Verzie: zmena → `version` v package.json → commit → aplikácie si zmenia commit v závislosti `git+https://github.com/supiik/pico-security.git#<commit>`.
- Pred commitom `npm test` a `npm run typecheck`.
