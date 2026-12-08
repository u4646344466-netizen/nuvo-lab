# nuvo lab

Lab web d'entraînement Mykonoss.

- `GET /` : page nuvo avec login normal.
- `POST /api/login` : authentification PBKDF2, pas de SQLi.
- `GET /api/search?q=` : ancienne recherche (vulnérabilité de laboratoire).
- `GET /api/flag` : drapeau après login.
- `GET /api/admin/state` et `POST /api/admin/round` : admin, clé `ADMIN_KEY`.

Le drapeau est stocké dans `/data/nuvo.db` et change via `/api/admin/round`.

## Déploiement

Variables :

- `ADMIN_KEY` : obligatoire, secrète.
- `DATA_DIR` : `/data`.

Ne jamais committer `/data`, les bases ou les clés.
