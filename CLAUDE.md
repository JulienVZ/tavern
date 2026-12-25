# CLAUDE.md — Tavern

> Nom de code provisoire : **Tavern** (à renommer avant la première release publique ; ne jamais utiliser « Discord », « cord » ou « Nitro » dans les noms, logos ou identifiants — marques déposées).

Ce fichier décrit le projet, les décisions déjà prises et les règles de travail. Lis-le entièrement avant toute tâche. En cas de conflit entre une demande ponctuelle et ce fichier, signale le conflit au lieu de trancher seul.

---

## 1. Vision

Application de messagerie / réseau social **auto-hébergeable**, équivalente fonctionnellement à Discord, pour un groupe d'amis (~35–40 utilisateurs par instance). Toutes les fonctionnalités « premium » de Discord sont **natives et gratuites**, limitées uniquement par la configuration de l'instance.

Trois piliers non négociables :

1. **Chiffrement de bout en bout partout** : messages privés, groupes, channels de serveurs, fichiers, appels audio/vidéo, partages d'écran. Le serveur ne voit jamais de contenu en clair.
2. **Client léger** : faible consommation RAM/CPU, sur Windows, macOS et Linux.
3. **Auto-hébergement simple** : projet open source sur GitHub ; n'importe qui doit pouvoir déployer sa propre instance pour ses amis avec un `docker compose up -d` et un fichier `.env`.

Hors périmètre v1 : fédération entre instances, applications mobiles (mais l'architecture doit les permettre : Tauri 2 supporte iOS/Android), bots/API publique, client web navigateur.

---

## 2. Fonctionnalités cibles

### Social
- Comptes utilisateurs, profils (pseudo, avatar animé, bannière, bio, statut personnalisé).
- Système d'amis : demandes, acceptation, blocage.
- Présence (en ligne / absent / ne pas déranger / invisible) et indicateur « en train d'écrire ».

### Messagerie
- Messages privés 1:1 et groupes privés (jusqu'à ~25 personnes).
- **Serveurs** avec **channels textuels** et **channels vocaux**, catégories, rôles et permissions.
- Messages : édition, suppression, réponses, réactions, mentions, emojis personnalisés (y compris animés), Markdown, aperçu de liens **généré côté client** (jamais côté serveur, sinon fuite d'URL).
- Pièces jointes chiffrées (images, vidéos, fichiers), limite de taille configurable par l'instance (défaut : 500 Mo).
- Recherche **locale** dans l'historique (le serveur ne peut pas indexer du contenu chiffré).

### Voix / vidéo
- Appels 1:1 et de groupe, channels vocaux persistants.
- Audio Opus haute qualité (jusqu'à 128 kb/s), suppression de bruit, push-to-talk, détection de voix.
- Webcam.
- **Partage d'écran 1080p 60 fps** par défaut (1440p/4K en option selon la config de l'instance), avec audio de l'application/système quand l'OS le permet.

### Administration d'instance
- Inscription **fermée par défaut** : création de compte via codes d'invitation générés par un admin.
- Panneau admin : utilisateurs, invitations, quotas de stockage, limites (taille d'upload, qualité max de stream).
- Aucune télémétrie, aucun appel vers un service tiers (pas d'analytics, pas de CDN externe, pas de polices Google).

---

## 3. Stack technique (décisions prises)

| Composant | Choix | Raison |
|---|---|---|
| Langage principal | **Rust** (édition 2024, stable) | Performance, faible RAM, sûreté mémoire (important pour réseau + crypto) |
| Client desktop | **Tauri 2** | Webview système au lieu de Chromium embarqué → bien moins de RAM qu'Electron |
| UI | **Svelte 5 + TypeScript + Vite** | Runtime minimal, pas de virtual DOM |
| Média (audio/vidéo/écran) | **LiveKit Rust SDK** dans le cœur Rust | **Jamais via le WebRTC du webview** : WebKitGTK (Linux) n'a pas de WebRTC fiable |
| Serveur média (SFU) | **LiveKit server** (auto-hébergé) | SFU éprouvé, pas de transcodage, E2EE supporté, TURN intégré |
| API + gateway temps réel | **Rust : axum + tokio**, WebSocket | |
| Sérialisation du protocole | **Protobuf (prost)**, versionné, compilé avec **protox** (pas de `protoc` requis) | Binaire (payloads chiffrés), évolution compatible |
| Base de données | **PostgreSQL** + **sqlx** (migrations versionnées) | Pas de Redis : inutile à cette échelle, simplifie l'auto-hébergement |
| Stockage fichiers | Backend abstrait : **système de fichiers local** (défaut) ou **S3-compatible** | Blobs déjà chiffrés côté client |
| E2EE messages | **MLS (RFC 9420) via OpenMLS 0.9** (fournisseur `openmls_rust_crypto`) | Conçu pour les groupes ; un seul protocole pour DM, groupes, channels. 0.9 plutôt que 0.8 : deux avis de décodage corrigés en 0.9 seulement (ADR 0019) |
| E2EE média | **LiveKit E2EE** avec **key provider personnalisé** alimenté par l'exporter MLS | |
| Authentification | **OPAQUE** (crate `opaque-ke`, KSF Argon2id) + TOTP ; WebAuthn/passkeys plus tard | Le serveur ne voit jamais le mot de passe |
| Stockage local client | **SQLCipher 4** via `rusqlite` (`bundled-sqlcipher`) : CommonCrypto sous macOS, **OpenSSL compilé depuis les sources et lié statiquement** sous Windows et Linux, clé brute de 256 bits (ADR 0017, 0018) | Seule exception à « pas d'OpenSSL », limitée à SQLCipher dans le client et vérifiée en CI. Toute faille d'OpenSSL impose une nouvelle version du client. Repli documenté : SQLite3 Multiple Ciphers, même format |
| Reverse proxy / TLS | **Caddy** (TLS automatique) dans le docker compose | |

`deny.toml` ignore RUSTSEC-2026-0620 pour `curve25519-dalek` 4.1.3 seulement (backend AVX-512, jamais compilé ; décision du 2026-12-02) : la CI échoue si un réglage `curve25519_dalek_backend`, `avx512` ou `target-cpu=native` apparaît dans un dossier `.cargo` à toute profondeur, les workflows, `.github/actions`, un Dockerfile, un `Cargo.toml`, `rust-toolchain.toml`, un script `*.sh` ou un `package.json`, si une toolchain nightly apparaît ailleurs que dans le job Miri et le workflow de fuzzing, ou si une 5.x inférieure à 5.1 revient dans `Cargo.lock` ; à retirer avec la migration vers opaque-ke 5 stable.

Avant d'ajouter une dépendance, vérifie qu'elle est maintenue, que sa licence est compatible (voir §10) et qu'elle passe `cargo deny`. Toute dépendance crypto ou réseau nouvelle doit faire l'objet d'un ADR.

**Toute nouvelle dépendance passe `cargo deny` avant d'être ajoutée** (essai sur une branche ou une copie du manifeste) ; tout avis de sécurité ou toute licence hors liste est signalé au mainteneur avant de continuer.

**Aucune exception dans `deny.toml` (avis ignoré, licence ou source ajoutée, interdiction levée) sans l'accord préalable du mainteneur.** Si `cargo deny` échoue, arrête-toi, présente l'analyse et attends la décision.

Les versions des crates évoluent : vérifie toujours la version actuelle et la doc à jour (docs.rs, changelogs) au lieu de te fier à ta mémoire, en particulier pour Tauri, OpenMLS, LiveKit et axum.

---

## 4. Architecture du dépôt (monorepo)

```
/
├── CLAUDE.md
├── README.md                  # Présentation, captures, quick start auto-hébergement
├── LICENSE                    # AGPL-3.0-or-later
├── SECURITY.md                # Politique de divulgation des vulnérabilités
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── Cargo.toml                 # Workspace Rust
├── rust-toolchain.toml
├── deny.toml                  # cargo-deny (licences, advisories, sources)
├── clippy.toml / rustfmt.toml # Lints et formatage
├── crates/
│   ├── protocol/              # Types partagés client/serveur, .proto, versionnage
│   ├── argon2-memory/         # Zone mémoire dédiée à Argon2id (mmap), effacée puis rendue au système ; seul `unsafe` du projet (ADR 0015)
│   ├── crypto/                # Wrapper OpenMLS, gestion des clés, dérivation clés média, chiffrement fichiers
│   ├── server/                # Binaire serveur : API REST, gateway WS, auth, permissions, stockage
│   ├── client-core/           # Logique client sans UI : réseau, MLS, store local, LiveKit, état
│   ├── media/                 # Capture écran/caméra/audio par OS, encodage matériel
│   └── e2e-tests/             # Tests de bout en bout : vrai client contre vrai serveur (PostgreSQL requis)
├── apps/
│   └── desktop/
│       ├── src-tauri/         # Glue Tauri : commandes, événements, fenêtres (mince, délègue à client-core)
│       └── ui/                # Svelte 5 + TS
├── deploy/
│   ├── docker-compose.yml     # server + postgres + livekit + caddy
│   ├── docker-compose.dev.yml # Surcharge de dév : serveur et Postgres publiés sur 127.0.0.1
│   ├── Dockerfile             # Image du serveur (multi-stage, distroless, non-root)
│   ├── .env.example           # Toutes les variables documentées
│   ├── livekit.yaml.example
│   ├── Caddyfile.example
│   └── scripts/               # init.sh, backup.sh, restore.sh, create-admin.sh
├── docs/
│   ├── architecture.md
│   ├── threat-model.md        # Ce que le serveur voit / ne voit pas, adversaires considérés
│   ├── protocol.md            # Messages gateway, flux MLS, flux d'appel
│   ├── database-schema.md     # Schéma PostgreSQL, classification de chaque colonne
│   ├── self-hosting.md        # Guide pas à pas (VPS et serveur maison), ports, DNS, sauvegardes
│   ├── configuration.md       # Référence de toutes les variables
│   └── adr/                   # Architecture Decision Records : 0001-xxx.md
└── .github/
    ├── workflows/             # CI + releases
    ├── ISSUE_TEMPLATE/
    └── dependabot.yml
```

Règles de dépendance entre crates :
- `protocol` ne dépend de rien d'interne.
- `argon2-memory` ne dépend de rien d'interne et ne contient que la zone mémoire d'Argon2id.
- `crypto` dépend de `protocol` et de `argon2-memory` uniquement.
- `server` dépend de `protocol` (et de `crypto` uniquement pour la vérification de signatures/KeyPackages, le suivi de l'état public des groupes et la signature des propositions Remove, **jamais** pour déchiffrer).
- `client-core` dépend de `protocol`, `crypto`, `media`.
- `apps/desktop/src-tauri` dépend de `client-core` et ne contient pas de logique métier.

L'UI ne touche jamais aux clés ni au contenu chiffré : elle reçoit des données déjà déchiffrées via les commandes/événements Tauri.

---

## 5. Modèle de sécurité

### Ce que le serveur peut voir (métadonnées, assumé et documenté dans `docs/threat-model.md`)
Identifiants des comptes et appareils, liste d'amis, appartenance aux serveurs/channels/groupes, horodatage et taille des messages, présence, indicateur de frappe, qui est dans quel appel. La signalisation LiveKit n'est pas chiffrée de bout en bout (seulement TLS).

Visibles aussi en v1 (décision du 2026-11-13) : les **handles**, les **noms de serveurs, de channels, de catégories et de rôles** (nécessaires aux permissions et aux invitations) et les **profils** (nom affiché, avatar, bannière, bio, statut personnalisé). Le chiffrement des profils par « profile key » est une évolution future (ADR 0008).

### Ce que le serveur ne doit JAMAIS voir
Contenu des messages, pièces jointes, noms de fichiers, emojis personnalisés, réactions, contenu des médias (audio/vidéo/écran), mots de passe, clés privées, aperçus de liens.

> Règle : si une fonctionnalité nécessite que le serveur lise du contenu, elle doit être reconçue côté client ou refusée. Ne jamais l'implémenter « temporairement » en clair.

### MLS
- Ciphersuite par défaut : `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- **Chaque appareil = une feuille MLS** (multi-appareil natif).
- Un groupe MLS par conversation : un par DM, un par groupe privé, **un par channel textuel** de serveur.
- Le serveur joue le rôle de **Delivery Service** et d'**Authentication Service** : stocke les KeyPackages, ordonne les commits par groupe (un seul commit accepté par epoch), relaie les messages chiffrés.
- Ajout/retrait de membres piloté par les rôles du serveur : quand un membre perd l'accès (kick, ban, retrait de rôle), un commit le retire du groupe → nouvelle epoch → il ne peut plus déchiffrer la suite.
- Retrait : le serveur coupe immédiatement la livraison au membre exclu, puis, en tant qu'**external sender** MLS déclaré dans le contexte de chaque groupe, émet la proposition `Remove` ; le premier client membre en ligne la committe automatiquement. Les clients refusent toute proposition externe autre que `Remove`.
- La clé de signature de l'external sender est une **clé dédiée**, distincte de tout autre secret d'instance, incluse dans les sauvegardes. Perte et rotation : voir ADR 0002.
- Messages de handshake (proposals, commits) en `PublicMessage` pour que le serveur puisse les valider et les ordonner ; messages applicatifs en `PrivateMessage`.
- Identité : un **secret racine de compte** (32 octets aléatoires) est la seule valeur chiffrée côté serveur, sous la clé d'export OPAQUE et sous la clé de récupération (format v2, ADR 0017). Tous les secrets à long terme du compte en dérivent par HKDF avec une étiquette propre : la graine de la clé d'identité de compte (AIK), qui signe le certificat de chaque appareil ; la part compte de la clé du store local de chaque appareil ; plus tard les clés des ADR 0008 et 0009. Ni le secret racine ni l'AIK ne sont stockés sur un appareil.
- Rotation régulière des clés (commit de mise à jour périodique).
- Un appareil déconnecté reste membre de ses conversations ; les messages l'attendent sur le serveur (`TAVERN_MESSAGE_RETENTION_DAYS`, 30 jours au plus). Un appareil resté sans connexion au-delà de `TAVERN_DEVICE_INACTIVE_DAYS` (par défaut la durée de rétention, **30 jours**, jamais plus) est retiré des groupes par une proposition `Remove` du serveur ; à son retour il rejoint par external commit, avec un trou dans l'historique que l'UI explique (décision du 2026-11-16, ADR 0019).
- Plan crypto MLS de M2 : ADR 0019 (accepté le 2026-11-16) — KeyPackages réclamables seulement entre amis (ou pour ses propres appareils) avec limite de fréquence (60 par heure et par demandeur ; 3 par heure et 10 par jour par paire demandeur-cible, ses propres appareils non comptés par paire ; configurables, compteurs en mémoire remis à zéro au redémarrage, à revoir au M3 ; décision du 2026-11-18), un seul DM par paire d'utilisateurs, DM en lecture seule après retrait d'ami ou blocage, envoi idempotent sur (appareil, `client_message_id`, conservé deux fois la rétention ; aucun renvoi d'un message plus ancien que la rétention), et après restauration d'une sauvegarde : toutes les sessions révoquées (reconnexion par mot de passe et TOTP), notice demandant de révoquer à nouveau les appareils révoqués depuis, conversations recréées. Restauration (décisions du 2026-11-24, tâche 9b) : détectée par `restore.sh` (génération d'instance) et, indépendamment, par un marqueur du serveur hors de la base (`TAVERN_DATA_DIR`, volume `server-data`, jamais sauvegardé) ; traitée au démarrage en une seule transaction, la génération marquée traitée à la fin ; KeyPackages à usage unique supprimés ; la notice `INSTANCE_RESTORED` porte la date de la sauvegarde et demande de refaire ce qui a été changé depuis (mot de passe et clé de récupération d'abord, puis appareils, blocages, amis, double authentification) ; génération de groupe = génération d'instance dans les 16 bits de poids fort ; recréation à la génération suivante du même bloc, au plus une fois par heure, ou, après une restauration, à `génération d'instance << 16` exactement (`GROUP_RECREATION_REQUIRED` pour le reste) ; numérotation de chaque conversation avancée de 2^32 ; invitations encore valides révoquées et notice dédiée aux administrateurs ; le serveur s'arrête si la base recule pendant qu'il tourne (le marqueur n'est jamais écrit en arrière) ; `restore.sh` arrête le serveur et refuse une sauvegarde d'un autre schéma. Décisions du 2026-11-17 : un participant peut n'avoir aucun appareil dans le groupe (il le rejoint ensuite par external commit) ; tout commit de membre porte les `Remove` du serveur en attente, et le serveur refuse (`REMOVAL_PENDING`) celui qui les omet ; après un external commit, le serveur réémet ses `Remove` encore applicables dans la nouvelle epoch, dans la même transaction ; le serveur exige que chaque feuille porte la clé et le certificat enrôlés de l'appareil, et un appareil ne change jamais de clé dans un groupe (sinon alarme) ; à la tâche 11, chaque appareil épingle dans son store local la clé de chaque appareil vu, (user_id, device_id) → clé, d'un groupe à l'autre, avec la même alarme ; aucune proposition `GroupContextExtensions` n'est acceptée.
- Conversations (décisions du 2026-11-18, ADR 0019 §4 et §16) : un DM avec un ex-ami reste listé en lecture seule (`read_only`), `POST /v1/conversations` le refuse (`NOT_FRIENDS`, comme pour un inconnu ou un blocage) et c'est le même DM qui redevient utilisable si les deux redeviennent amis ; une conversation peut exister sans groupe MLS (epoch null), et n'importe quel appareil actif de l'un ou l'autre participant peut alors le créer (le premier commit de l'epoch 0 l'emporte).
- Séquence et événements (décisions du 2026-11-23, relecture de la tâche 8, ADR 0019) : les événements poussés sont des notifications, pas une source fiable ; le client traite la séquence de chaque conversation dans l'ordre de ses numéros et comble un trou par `FetchMessages` ; une connexion dont la file d'événements déborde est fermée (4009) ; les limites de la gateway sont par appareil, d'une connexion à l'autre, avec 10 `Hello` par minute ; un DM en lecture seule refuse aussi `FetchGroupInfo` (`NOT_FRIENDS`, `BLOCKED` pour celui qui bloque) ; un message applicatif chiffré peut atteindre 65 Kio (64 Kio de contenu plus le surcoût MLS mesuré, avec une marge).
- Amis et blocages : ADR 0020 (accepté le 2026-11-18) — demande par handle (`NOT_FOUND` pour un handle inconnu, 20 demandes par heure et par utilisateur), une seule demande en attente par paire, demandes croisées valant acceptation, blocage jamais révélé au bloqué ; une demande envoyée à quelqu'un qui vous bloque reste visible de son seul expéditeur, sans événement chez le bloqueur, et elle est supprimée au déblocage.
- Moteur client (décisions du 2026-11-25, tâche 10 découpée en 10a, 10b et 10c, ADR 0019) : StorageProvider OpenMLS dans `client-core`, sur la transaction SQLCipher de l'opération ; ce qu'OpenMLS supprime est supprimé, `secure_delete` actif et journal WAL vidé et tronqué après coup ; clé privée d'un dernier recours remplacé gardée 30 jours ; KeyPackages non confirmés renvoyés tels quels, au plus 20 en attente, un paquet déjà envoyé puis refusé gardé mais jamais renvoyé ; entretien des KeyPackages à la connexion, sur `KeyPackagesLow` et toutes les heures même hors ligne, les suppressions locales ne dépendant jamais d'une réponse du serveur ; store en `synchronous = FULL` (et `fullfsync` sous macOS) : toute action visible du serveur suit une écriture locale durable ; une requête gateway abandonnée avant envoi n'est jamais envoyée, et `TimedOut` signifie « résultat inconnu » (après un `SubmitCommit` sans réponse, l'issue se lit dans la séquence) ; la boucle de la gateway n'attend jamais l'application : seules les notifications de séquence peuvent être perdues (`EventsMissed`), tout autre événement qui déborde (liste fermée) ferme la connexion pour que `Ready` rejoue tout ; certificat de l'appareil vérifié sous l'AIK avant d'être gardé (décisions du 2026-11-25, relecture de la tâche 10a) ; une seule fenêtre par profil (verrou exclusif, exigé par `LocalStore::open`), checkpoint du journal borné à 50 ms et retenté (décision du 2026-11-26) ; oubli local des KeyPackages dès le démarrage ; pour la 10b : l'état de connexion se lit dans `RequestError` et `is_connected()`, jamais dans les événements, et chaque `Connected` fait tout relire ; file d'envoi persistante, 3 échecs comptés seulement sur refus du serveur ou délai dépassé pendant une connexion active, délais croissants, hors ligne aucune tentative consommée ; resynchronisation bornée (un second `OutOfSync` en 24 h, ou un quatrième en 30 jours : conversation cassée avec alarme) ; mise à jour de sa feuille vérifiée à la connexion puis toutes les 24 h. Plan de la 10b (validé le 2026-12-01, ADR 0019, section « Task 10b ») : gateway mineure 9 (`SubmitCommit` idempotent sur (appareil, SHA-256 du commit), l'accusé d'origine rendu avant tout contrôle de génération ou d'epoch, enregistrement gardé deux fois la rétention ; `Ready.Limits.message_retention_days` ; `WelcomeEvent.joined_seq`, le numéro du commit qui a ajouté l'appareil, écrit comme curseur dans la transaction de la jonction) ; sous la mineure 9, conversations en lecture seule « instance trop ancienne », sans mode dégradé ; `AckWelcome` dès l'écriture dans l'inbox, en dernière priorité ; cadence de 25 requêtes par 10 s (commits et envois, puis lectures, puis `AckMessages`, puis `AckWelcome`) ; outbox en trois classes de refus (définitifs : échec immédiat ; d'état : pause, rien compté ; transitoires : seuls comptés pour les 3 échecs) ; bornes d'`OutOfSync` comptant seules les resynchronisations dues à `OutOfSync` ; un seul commit en attente par conversation, outbox en pause pendant ce temps ; son propre commit retrouvé dans la séquence fusionné s'il a le hash du commit en attente, `OutOfSync` sinon ; après une resynchronisation, les numéros sautés écrits comme un trou visible ; avant tout external commit, l'ancien groupe local supprimé dans la même transaction (`MlsError::GroupExists` sinon) ; relecture du plan v2 appliquée telle que proposée (2026-12-02) : création refusée en `INVALID_COMMIT` refaite une fois avec de nouveaux KeyPackages puis laissée à un autre appareil ; un Welcome traité dans tout état sauf en `Joined` à la même génération (abandonné), pendant un external commit ou sa propre création en attente (il attend leur issue) ; chaque entrée en `AwaitingWelcome` envoie sa propre barrière après la liste ; commit de membre perdu en `STALE_EPOCH` refait aussitôt s'il est encore nécessaire ; commit en attente au-delà de la rétention (la plus petite de celle du premier envoi et de l'actuelle) jamais renvoyé à l'aveugle ; erreur locale retentée avec délais croissants (1 à 60 s), sans resynchronisation ; relecture de a19dd6d..a8b802d appliquée (2026-12-02) : transition écrite dans la transaction du lot, de la jonction ou de la fusion ; `Broken(Alarm)` sans aucune sortie automatique (ni Welcome, abandonné, ni recréation, notée pour après la levée de l'alarme par l'utilisateur), alarmes gardées dans une table à part qu'aucune transition n'efface ; barrière conclue par le lecteur d'événements une fois l'inbox écrite, lecteur jamais bloqué par l'application ; erreurs MLS classées explicitement (seuls stockage et bogues d'OpenMLS sont locaux, tout refus non classé est un refus), état visible après 3 échecs locaux, transitions globales jamais bloquées ; jonction par Welcome : génération lue avant toute suppression, la même ou plus ancienne abandonnée sans toucher au stockage, une plus récente jointe dans une seule transaction ; création impossible remise à zéro sur changement de circonstance (au plus une fois par 24 h), visible, et nouvel essai manuel ; relecture de a8b802d..da59e63 appliquée (2026-12-03) : au-delà de 1 024 événements en attente de l'application, la file est remplacée par un seul marqueur « tout relire » et la connexion rejouée une seule fois jusqu'à ce que l'application ait vidé la file, jamais sur un `Connected` ; une requête jamais envoyée alors que la gateway reste connectée, ou sans réponse, est retentée avec des délais croissants (1 à 60 s : commit, outbox, lecture, signalement, passe) ; trou écrit au retour par external commit d'un appareil déjà membre (curseur > 0), jamais pour un nouvel appareil ; `JoinConversation` ne fait quitter qu'une fois la lecture arrivée au bout ; commit 6a (2026-12-03) : le client desktop tourne sur le moteur (`Client::start_sync` remplace `connect_gateway`), arrêté et attendu avant la fermeture du store, avant « Se déconnecter et effacer cet appareil » et sur `SessionEnded` ; clé d'identité de chaque utilisateur épinglée dans le store local à la première utilisation (ami : liste d'amis ; soi : l'instance), jamais remplacée (schéma 7) ; fonctionnalité `test-faults` de `client-core` réservée aux tests, absente des builds livrés (vérifié en CI) ; commit 6b (2026-12-03) : preuves contre le vrai serveur (13 tests e2e, accusé perdu via un proxy, NotSent connecté, une ligne de test par point de crash dont un vrai `kill -9`) ; file de la gateway de 1 024 événements (un rejeu de `Ready` doit y tenir), un `Hello` refusé `RATE_LIMITED` n'arrête jamais la session ; un trou s'écrit autour des lignes déjà présentes ; après une jonction par Welcome, lecture avant la mise à jour de la feuille ; **tâche 10b close le 2026-12-08** (issues #13 et #14 pour la suite) ; plan v2 de la 10c validé le 2026-12-12 (ADR 0019, section « Task 10c ») : seule la liste lance une recréation (ou l'utilisateur) ; `generation` reste celle du groupe tenu, la visée dans `recreation`, une génération égale à la visée laissée à l'accusé, `STALE_EPOCH` = recréation perdue ; ancienne séquence lue jusqu'au bout sans transition ni trou jusqu'à la recréation ; génération d'instance écrite et vérifiée par le transmetteur avant de livrer `Connected`, recul = arrêt complet visible sans sortie automatique ; appareil désigné par rang (rang 1 au moins sans groupe local, rang 0 pour une demande de l'utilisateur) ; « réessayer » compté et passant outre les bornes une fois ; une ligne par génération ; feuille tous les 7 jours et après 100 envois ; relecture à mi-parcours de 361a116..463d1e0 appliquée (2026-12-13) : génération lue dans le cadre de tout message, avant le contrôle du trou ; une ligne illisible cède la place au texte ; dans l'ancienne séquence, seul `NOT_A_MEMBER` en est la fin ; C en tête du commit 4, avant tout traitement de la restauration ; commit 4 (2026-12-13) : génération d'instance écrite par le transmetteur avant de livrer `Connected` et avant l'entretien, recul = `InstanceWentBack`, moteur et entretien arrêtés ; restauration traitée dans la même transaction (paquets à usage unique oubliés, derniers recours en grâce jamais renvoyés), date de la sauvegarde gardée avant l'acquittement ; autre utilisateur de chaque DM gardé (schéma 9), DM absent de la liste lié à sa suite avant sa ligne, outbox déplacée, recréé après une restauration par l'appareil désigné, `NOT_FRIENDS` en attente de `FriendshipChanged` ; commit 5 : feuille due sans date connue, à 7 jours ou après 100 envois de l'appareil (comptés dans la transaction de l'accusé ou de la découverte dans la séquence), contrôlée toutes les 24 h et à chaque passe, date et compteur remis à la fusion de tout commit à chemin de l'appareil ; commit 6 : restauration de bout en bout sur une base propre au test, recréations e2e et points de crash (dont un `kill -9` à la recréation acceptée) ; un appareil laissé hors d'une création rejoint sur `JoinConversation` même en `NoGroup` ; une recréation n'est demandée que pour une génération postérieure à celle tenue (liste périmée sinon) ; relecture finale appliquée (2026-12-14) : suite d'un DM liée même si son Welcome précède la liste (ligne existante liée, outbox déplacée, aucun `POST` quand la liste a déjà un DM de la paire), connexion utilisée seulement une fois sa génération d'instance vérifiée, messages non envoyés ramenés à l'ancien DM quand le lien se perd, messages en échec déplacés aussi ; **tâche 10c close le 2026-12-14** (issues #17 et #18 pour la suite) ; relecture finale de la 10b appliquée (2026-12-07) : clé d'identité servie différente de la clé épinglée = alarme nommant l'utilisateur, jamais de remplacement ; un utilisateur sans clé de confiance = « clé indisponible » (attente, lecture seule), jamais une alarme ; chaque paquet d'un claim traité à part ; cadence en seau à jetons (25, rechargé à 2,5 par seconde ; accusés seulement s'il reste 5 jetons) ; un Welcome qui ne tient pas dans la file est abandonné avec `WelcomesMissed`, aucune barrière conclue tant qu'il en manque, replay une fois les accusés confirmés, au plus une fois par connexion ; verrou de profil vérifié dès l'ouverture de la fenêtre ; une surveillance de CI en tâche de fond dure au plus 90 minutes et s'arrête d'elle-même en cas d'erreur ; jonction automatique, jamais conditionnée à une action de l'utilisateur ; le store lié au profil et à l'instance (schéma 4, aucun chemin absolu, chemins canonicalisés à l'ouverture).
- Durée de vie des feuilles (décision du 2026-11-26, ADR 0019 §3) : OpenMLS refuse toute jonction (Welcome ou external commit) d'un groupe dont une feuille jamais mise à jour a dépassé la durée de vie de son KeyPackage (90 jours) ; aucune feuille expirée ne doit donc rester dans un tree : l'instance ne sert un paquet que s'il vit encore `TAVERN_MESSAGE_RETENTION_DAYS` + 7 jours (37 par défaut) ; un appareil met à jour une feuille issue d'un paquet dès le premier entretien après la jonction (créateur compris) ; les inactifs sont retirés à 30 jours au plus ; le serveur émet un `Remove` pour toute feuille jamais mise à jour 7 jours avant sa fin (même chemin que les inactifs). Le blocage dure tant qu'aucun membre ne committe ce `Remove` ; l'appareil retiré revient seul par external commit (`JoinConversation`). Quand plus aucune feuille ne peut committer (toutes en retrait), le serveur déclare le groupe mort (`group_dead`, décision du 2026-11-28) : seule sa recréation à la génération suivante est acceptée (la première l'emporte, les suivantes `STALE_EPOCH`), les appareils actifs des participants reçoivent `RecreateConversation`, la cause pouvant aussi être une feuille sans état utilisable (Welcome jamais traité, store réinitialisé, OutOfSync) : un appareil-feuille sans état tente tout de suite un external commit de resynchronisation, et s'il échoue le signale une fois (`ReportUnjoinable`, uniquement à une instance en gateway mineure 8 ou plus), ce qui fait retirer sa propre feuille et jamais une autre (au plus un signalement accepté par heure, appareil et conversation, décision du 2026-11-28), puis attend `JoinConversation` ou `RecreateConversation` sans boucle ; recréation côté client en 10c, qui gère aussi un DM mort entre ex-amis (`NOT_FRIENDS` sans boucle, nouvel essai après `FriendshipChanged`). Côté client, un paquet sort du stock à 53 jours, le dernier recours tourne à 30, les clés privées sont oubliées à 90 ; la vérification de durée de vie d'OpenMLS reste active partout. Tout Welcome impossible à traiter donne un état visible et une jonction par `JoinConversation`, jamais une boucle (10b).
- Vérification d'identité entre utilisateurs : numéros de sécurité / QR code (comparaison des clés d'identité).
- Confiance entre utilisateurs (tâche 11, plan v2 validé le 2026-12-14, relecture à mi-parcours appliquée le 2026-12-15, ADR 0019 section « Task 11 ») : clé d'identité de chaque utilisateur et clé de chaque appareil épinglées, jamais remplacées ni supprimées (déclencheurs du store, schéma 10) ; sa propre clé épinglée au déverrouillage du secret racine, jamais depuis `me`, comparée à chaque connexion (clé servie différente = alarme du compte, qui ne bloque aucune conversation et ne se lève que si l'instance sert de nouveau la clé épinglée) ; un changement de clé enregistré une fois, alarme dédoublonnée par conversation ; levée simple refusée tant qu'un `IdentityChanged` ou un `DeviceChanged` est ouvert ; « garder la clé épinglée » garde le changement pour tout le compte mais ne lève l'alarme que dans sa conversation (l'interface de la tâche 12 doit le dire), puis recrée le groupe avec les clés épinglées sans jamais rejoindre une génération ≤ celle de l'alarme ; tant que l'instance sert l'autre clé, cette recréation est refusée (`INVALID_COMMIT`), refaite une fois puis laissée, et la passe relit les clés de cette conversation à chaque connexion : la clé épinglée servie de nouveau la relance ; l'écriture d'un changement de clé d'appareil et de son alarme dans une seule transaction ; numéro de sécurité de 60 chiffres et charge QR (affichée, non scannée, issue #19), marque de vérification propre à chaque appareil, état « réépinglé » après une réinitialisation du store ; un client plus ancien qu'un certificat du groupe se met en pause et l'affiche (issue #13) ; commandes Tauri sans écran (D8), écrans à la tâche 12 ; relecture finale appliquée (2026-12-15) : un store jamais démarré dont l'épinglage de sa propre clé est faux n'est plus une impasse (la connexion par mot de passe connaît la vraie clé du compte : `OwnKeyPinWrong` si le certificat ne se vérifie que sous elle, un certificat forgé garde `UntrustedKeyMaterial` ; session oubliée, effacement de l'appareil sans moteur, proposé par l'écran de connexion) ; levée de l'alarme du compte après une relecture de `me` enregistrée comme toute lecture (une autre clé relève l'alarme), comparaison et levée dans une transaction, refus distinct hors ligne ; `lift_account_alarm` et `mark_verified` écrivent directement dans le store, l'interface relit les alarmes après l'événement sans se fier au `Ok` ; l'écran de confiance ne présente pas `key_changed` comme actuel ; **tâche 11 close le 2026-12-15** (issue #23 pour la suite).
- Écrans de messagerie (tâche 12, plan v2 validé avec les maquettes le 2026-12-16, relecture à mi-parcours appliquée le 2026-12-16, ADR 0019 section « Task 12 ») : schéma 11 sans reconstruction de table ; une fenêtre d'au plus 500 lignes (jamais plus que ce que le shell rend en une lecture, `ROWS_AT_MOST` : un test échoue sinon ; 600 à l'origine, décision du 2026-12-22) lue par 100 avec l'état dans une transaction ; non-lus comptés en lignes après `read_up_to_seq`, jamais par différence de numéros, marqués seulement une fois le bas visible ; « Supprimer » d'un message en échec dit qu'il est supprimé de cet appareil et a peut-être été reçu ; un seul bandeau par conversation, la première ligne vraie dans l'ordre du rapport (I1), fonction pure testée ligne par ligne et par recouvrement, le composeur la suit ; bandeaux globaux empilés (instance revenue en arrière, alarme du compte, hors ligne, horloge, réinitialisation du store jusqu'à « Compris », acquittement sans date venue de l'interface) ; écran de confiance relu après chaque action et chaque événement, « Marquer comme vérifié » jamais pendant l'alarme du compte, appareils des autres désignés par le début de leur identifiant (l'instance ne sert pas leurs noms) ; signé avec le moteur arrêté, toute commande répond `sync_stopped`, jamais `not_signed_in` ; tout couple de couleurs du texte, des bandeaux et des pastilles tient WCAG 2.1 AA dans les deux thèmes (test sur les jetons d'`app.css`).
- Corrections après la CI de 2dc093a (décisions du 2026-12-16, ADR 0019) : un commit de membre déjà envoyé une fois, dont l'issue est inconnue, n'est renvoyé qu'après une lecture de la séquence arrivée au bout (`Flush` et `Build`) ; gateway mineure 10 : le contrôle de session de chaque requête, celui de l'enregistrement et la réponse au `Hello` (client en mineure 10 ou plus) envoient `SessionRevoked` avec la raison avant 4003 quand le serveur la garde (appareil révoqué, compte désactivé) ; un 4003 sans trame fait reconnecter le client une seule fois pour l'apprendre, jamais une boucle, et une session reprise refusée par REST la demande de même ; un appareil qui apprend sa révocation efface ses clés et son store local.
- Vérification à la main de la tâche 12 (décisions du 2026-12-17, ADR 0019) : hors connexion, un message en attente dit « en attente de la connexion », jamais « envoi » ; tout changement d'amitié relit la liste (DM en lecture seule tout de suite des deux côtés) ; un appareil que l'instance ne connaît plus à la connexion est effacé et retiré des comptes de cet ordinateur, le message nommant les deux causes possibles (révocation ou instance restaurée, indiscernables à la connexion) ; une révocation apprise par la gateway (au démarrage ou pendant la session) dit « Cet appareil a été révoqué » ; une requête refusée `SESSION_ENDED` avant que la gateway ne le dise en demande la raison et efface un appareil révoqué ; un appareil ajouté après le début d'un DM garde le numéro à partir duquel il le tient (schéma 12) et son historique commence par « Les messages antérieurs à l'ajout de cet appareil ne sont pas disponibles ici » (historique sur un nouvel appareil : issue #24, après le M2, avec un ADR et le modèle de menace) ; fenêtre d'au moins 940 × 600 points.
- Relecture finale de la tâche 12 (décisions du 2026-12-18, ADR 0019) : DM marqué lu seulement fenêtre visible et au premier plan, vue en bas, réévalué au retour au premier plan, numéro mis à jour après le succès et retenté ; handle à côté du pseudo partout où il est question de confiance (en entier sur l'écran de confiance), et dans la liste ; chaque valeur insérée dans une phrase isolée (U+2068 … U+2069), substitution en une passe ; « Recréer » jamais proposé en lecture seule ; bandeau « hors ligne » fondé sur les événements de la gateway ; effacement après révocation noté à côté du store et terminé au lancement suivant, avant tout le reste ; liste de vérification à la main dans `docs/manual-checks.md`, à chaque version et au premier test sous Windows et Linux (WebView2 et WebKitGTK vérifiés à ce moment-là) ; image de l'action cargo-deny gardée, `cargo install cargo-deny --locked` en 0.22 exacte si un 429 revient ; sauvegarde chiffrée de l'historique validée comme option activée volontairement (issue #24).
- Dernières corrections de la tâche 12 (décisions du 2026-12-22, ADR 0019) : une suppression dans le trousseau n'est jamais crue sur parole (supprimer, relire, recommencer, trois fois au plus) ; la note `.erase` reste tant qu'une partie de l'effacement manque, et une connexion finit d'abord l'effacement en attente ; le message après une révocation ne dit « effacées » que si l'effacement est vérifié, sinon que Tavern réessaiera au prochain lancement ; la raison d'une fin de session se demande à la gateway sans tenir la session du shell, et la fin d'une ancienne session ne touche jamais une connexion plus récente ; schéma 13, `recreate_cause`, écrit avec la décision de garder la clé épinglée, texte neutre si la cause est inconnue ; un DM cassé en lecture seule dit qu'il ne peut pas être recréé ; U+202A à U+202E et U+2066 à U+2069 retirés de tout nom affiché ou inséré ; un appareil ajouté en retard avant le schéma 12 garde « Début de cette conversation », sans rattrapage ; fenêtre minimale trop grande pour certains écrans mis à l'échelle : issue #25, au premier test sous Windows.
- Corrections après les mesures du 2026-12-22 (ADR 0019) : un DM défilé garde en place une ligne vue (`overflow-anchor: none`), jamais la hauteur totale ; une seule lecture par événement ; une vue fermée ne marque plus rien comme lu ; « Se déconnecter et effacer cet appareil » dit ce que sont devenues les données (`Erasure`, `#[must_use]`), une erreur voulant dire seulement « pas révoqué » ; note d'effacement dans l'index du trousseau quand le fichier `.erase` ne peut pas être écrit, effacements en attente finis avant de contacter l'instance ; extrait de la liste nettoyé et isolé comme un nom, à l'affichage seulement.
- Bouton « Nouveaux messages » (décisions du 2026-12-23, ADR 0019) : proposé dès qu'un message arrive alors que la vue n'est pas en bas, d'après le numéro de la dernière ligne de la conversation (lu dans la même transaction que la fenêtre), jamais d'après la fenêtre chargée ; il mène au dernier message même s'il n'est pas chargé, et le message reste non lu jusque-là. Effacement que ni le disque ni le trousseau ne peuvent noter : limite acceptée, documentée dans `docs/threat-model.md`. Port 8443 pour Caddy dans le job de déploiement de la CI seulement, 443 partout ailleurs.
- **Tâche 12 close le 2026-12-23** (`c9d7860`, ADR 0019) : les effacements en attente sont finis au démarrage sous le verrou de session, relâché avant tout appel réseau, jamais à côté d'une connexion en cours ; trois mineurs de la vue d'un DM pour le début du M3 : issue #29.

### Médias
- Clé E2EE d'un appel dérivée via `MLS-Exporter` du groupe MLS associé (channel vocal ↔ groupe MLS dédié, appel DM ↔ groupe du DM), une clé par (epoch, participant), poussée via `KeyProvider::set_key` du SDK LiveKit à chaque epoch.
- Rotation de la clé média à chaque changement d'epoch (arrivée/départ d'un participant).
- Le serveur délivre les tokens LiveKit **après** vérification des permissions.

### Fichiers
- Chiffrement côté client (AES-256-GCM ou XChaCha20-Poly1305, clé aléatoire par fichier), upload du blob chiffré, la clé et les métadonnées (nom, type, dimensions) voyagent dans le message MLS.
- Les miniatures sont générées côté client et chiffrées de la même manière.

### Comptes et sessions
- Enregistrement et connexion via **OPAQUE**. Pas d'envoi du mot de passe au serveur, sous aucune forme.
- Sessions : token opaque aléatoire, stocké **haché** côté serveur, lié à un appareil, révocable depuis les paramètres.
- TOTP optionnel dès la v1, passkeys plus tard.
- Clé de récupération générée à la création du compte (affichée une seule fois) pour restaurer l'identité sur un nouvel appareil.
- Robustesse du mot de passe imposée **côté client** à l'inscription et au changement (12 caractères minimum, estimation type zxcvbn ≥ 3/4) : il protège aussi la clé d'identité du compte.
- Chaque enrôlement d'appareil est notifié à tous les appareils existants du compte (avec action de révocation) et affiché à ses contacts dans les conversations partagées.
- **Notices de sécurité** (ADR 0016) : TOTP désactivé par un admin, mot de passe changé, compte récupéré par clé, appareil révoqué, clé de récupération régénérée. Enregistrées côté serveur (type énuméré et date, aucun texte libre), rejouées à chaque connexion et acquittées appareil par appareil : un appareil hors ligne ou déconnecté est prévenu lui aussi. Un appareil n'est pas prévenu de ce qui précède son enrôlement, sauf pour le TOTP désactivé par un admin et le compte récupéré par clé, signalés aussi aux appareils enrôlés ensuite tant qu'aucun appareil du compte ne les a acquittés (et, pour le TOTP, tant qu'il n'a pas été réactivé). Tout nouvel événement sensible d'un compte passe par ce mécanisme, jamais par un simple événement gateway.
- Un nouvel appareil n'a pas d'historique en v1 : l'UI l'explique à l'enrôlement et en tête de chaque conversation (ADR 0006, ADR 0009).
- Quand le serveur répond `REMOVAL_PENDING` ou `STALE_EPOCH`, le client committe/applique ce qui est en attente puis renvoie le message automatiquement, sans erreur visible.
- Rate limiting sur toutes les routes d'auth (30/min par adresse, 5/min par handle). Derrière Caddy, l'adresse est la **dernière** entrée de `X-Forwarded-For` ; le serveur ne publie aucun port (vérifié en CI).
- Le **handle** est l'identifiant OPAQUE : non modifiable en v1, forme canonique stricte (ASCII `a–z 0–9 _ .`, 2 à 32 caractères, minuscules), implémentée une seule fois dans `tavern_protocol::handle` pour le client et le serveur.
- Changements d'identifiants (ADR 0003) : chacun est autorisé par une signature de l'AIK sur un défi à usage unique. Récupération : nouveau mot de passe, toutes les sessions révoquées, TOTP conservé. Changement de mot de passe : les autres sessions sont révoquées. La clé de récupération peut être régénérée (l'ancienne cesse de fonctionner).
- Un admin peut désactiver le TOTP d'un utilisateur (téléphone et codes perdus) : appareils notifiés, action journalisée (`admin_audit_log`).
- Argon2id : 128 Mio, t=3, p=1 (mesures dans l'ADR 0003). Dépassement transitoire assumé du budget RAM pendant une connexion ; la mémoire de travail vient d'une zone dédiée, effacée puis rendue au système dès la fin du calcul (ADR 0015, test `argon2_memory_release` en CI).
- Identité d'appareil et déconnexion (ADR 0017) : une fiche de trousseau par instance, profil et compte, plus un index des comptes connus. La déconnexion garde l'appareil et sa clé, et retire le jeton de session et la clé du store local ; la reconnexion au même compte retrouve le même appareil et son historique. « Se déconnecter et effacer cet appareil » révoque l'appareil et supprime clés et données locales. Hors connexion, la clé du store n'existe que chiffrée, sous une clé qui exige à la fois la part dérivée du secret racine (donc le mot de passe) et la part du serveur (`devices.local_store_share`, effacée à la révocation). Sessions : expiration glissante de 90 jours.

### Règles de code liées à la sécurité
- **Ne jamais implémenter de primitive cryptographique soi-même.** Utiliser OpenMLS, RustCrypto, `rustls`, `opaque-ke`.
- Pas de `unsafe` sans commentaire `// SAFETY:` justifié et revue explicite ; `#![forbid(unsafe_code)]` dans `protocol`, `crypto`, `server`. Le seul `unsafe` du projet est dans `crates/argon2-memory` (ADR 0015), testé sous Miri en CI ; toute modification de cette crate demande une revue explicite.
- Zéroïser les secrets en mémoire (`zeroize`).
- Ne jamais logger : secrets, tokens, clés, payloads chiffrés, contenu en clair.
- Toute entrée réseau est non fiable : validation stricte, tailles maximales, timeouts.
- Une panique déclenchée par une entrée réseau ne doit jamais arrêter le serveur, seulement faire échouer la requête (500) ou la connexion WebSocket (1011), avec un journal sans contenu : le serveur se construit avec le profil `server` (`panic = "unwind"`, `cargo build --profile server`), le client garde `abort` ; le travail bloquant passe par `panics::blocking`, jamais par `spawn_blocking` directement (clippy l'impose dans le serveur), car l'affichage d'une `JoinError` cite le message de la panique (décisions du 2026-11-18, ADR 0019 §18).
- Fuzzing (`cargo-fuzz`) sur le décodage du protocole.

---

## 6. Performance (budgets)

| Mesure | Cible |
|---|---|
| RAM client au repos : build release, fenêtre ouverte et connectée, DM de 5 000 messages ouvert sans défilement | < 150 Mo |
| RAM client après un long défilement (pic, noté à part) | alerte à 250 Mo ; aucune hausse d'un cycle à l'autre sur trois cycles (ouvrir le DM, remonter tout en haut, le quitter) |
| RAM client en appel vocal | < 200 Mo |
| RAM client en partage d'écran 1080p60 | < 300 Mo |
| Démarrage à froid du client | < 2 s |
| Latence d'envoi de message (LAN) | < 100 ms de bout en bout |
| Serveur complet (API + Postgres + LiveKit) pour 40 utilisateurs | tient sur 4 vCPU / 8 Go |

La RAM du client est le total de `tavern-desktop`, de la page web, de « Graphics and Media » et de « Networking » (« Memory » du Moniteur d'activité) ; AutoFill, service de macOS, est noté à part. Elle se mesure sur un build release, jamais en mode dev. Marche à suivre, valeurs mesurées à la main les 2026-12-22 et 2026-12-23 (130,9 Mo DM ouvert ; 192,8, 213,7 puis 221,6 Mo après défilement sur trois cycles : règle gardée, pas strictement tenue, dix cycles à mesurer à la tâche 14) et essais déjà faits : étape 22 de `docs/manual-checks.md` et ADR 0019, section « Task 12 » (décisions du 2026-12-22).

Leviers : virtualisation des listes de messages dans l'UI, chargement paginé de l'historique, pas de rendu vidéo dans le webview si un rendu natif (wgpu) est possible, encodage matériel, simulcast pour les spectateurs avec une connexion plus faible.

Si une modification risque de dépasser un budget, mesure avant/après et indique-le.

---

## 7. Partage d'écran et capture (crate `media`)

- Windows : Windows Graphics Capture (repli DXGI Desktop Duplication).
- macOS : ScreenCaptureKit (demande de permission « Enregistrement de l'écran »).
- Linux : PipeWire via `xdg-desktop-portal` (obligatoire sous Wayland), X11 en repli.
- Capture via `libwebrtc::desktop_capturer` (fourni par le SDK LiveKit) en premier choix ; la crate `scap` est écartée (non maintenue). Les API ci-dessus ne sont utilisées directement, en repli par OS, que si les mesures du M7 l'exigent (ADR 0004).
- Audio système/application pendant le partage d'écran : implémenté par OS dans cette crate, au M7.
- Encodage matériel en v1 : celui du SDK LiveKit (VideoToolbox sur macOS, NVENC et VAAPI sur Linux, NVENC sur Windows) ; repli logiciel OpenH264. Un encodeur Media Foundation (QuickSync/AMF) via `NativeVideoSource::new_encoded` est à décider au M7 après mesure.
- Codecs : H.264 par défaut (compatibilité, encodage matériel partout) ; AV1/VP9 si l'encodeur matériel est disponible des deux côtés.
- Défaut 1080p60 ≈ 8 Mb/s, réglable ; mode « texte/net » (priorité résolution) vs « jeu/fluide » (priorité fps).
- Vérifier ce que le SDK Rust de LiveKit / libwebrtc gère nativement (sources vidéo, encodeurs matériels) avant de réimplémenter.

---

## 8. Auto-hébergement

L'expérience d'un admin d'instance est une fonctionnalité à part entière.

- Déploiement de référence : `deploy/docker-compose.yml` avec `server`, `postgres`, `livekit`, `caddy`. Une seule commande, un seul `.env`.
- Toute la configuration passe par variables d'environnement (avec fichier de config optionnel). **Aucun domaine, IP ou secret codé en dur.**
- Les secrets sont générés par un script (`deploy/scripts/init.sh`, qui appelle `tavern-server gen-secrets`) si absents, chacun avec un usage unique : clés LiveKit, setup serveur OPAQUE, clé de signature MLS external sender (dédiée), clé de chiffrement des secrets TOTP, clé de confidentialité des handles (réponses factices).
- Migrations de base appliquées automatiquement au démarrage du serveur (avec option pour les désactiver).
- `deploy/scripts/create-admin.sh` pour créer le premier compte admin / le premier code d'invitation.
- Endpoint `/health` et `/version` (ce dernier indique le commit du build).
- Logs de requêtes au niveau info (sauf `/health`, au niveau debug) : méthode, gabarit de route, code, durée. Jamais d'adresse IP, de handle, de jeton, d'URL brute ni de corps. Sous `info`, seuls les modules du serveur journalisent, quel que soit `TAVERN_LOG_LEVEL` : liste autorisée dans `telemetry.rs`, dépendances plafonnées à `info` (à `trace`, tungstenite écrivait chaque trame, dont le jeton du `Hello` ; décision du 2026-12-25).
- Scripts de sauvegarde/restauration (dump Postgres + dossier des blobs + secrets d'instance, dont le setup OPAQUE et la clé external sender).
- Ports LiveKit par défaut : signalisation derrière Caddy (443), un seul port UDP en mux pour le média, 7881/TCP en repli. **TURN désactivé par défaut en v1** ; TURN/TLS sur 5349 avec le volume de certificats de Caddy partagé est une option documentée dans `docs/self-hosting.md`. `network_mode: host` avec plage UDP documenté comme option avancée sous Linux.
- Le client demande l'URL de l'instance au premier lancement (comme Element ou Mattermost). Architecture prête pour plusieurs instances dans un même client (pas obligatoire en v1).
- Documentation `docs/self-hosting.md` : prérequis matériels, ports à ouvrir (HTTPS 443 ; port UDP mux et 7881/TCP de LiveKit ; TURN/TLS 5349 en option — vérifier la doc LiveKit à jour), DNS, configuration box internet (serveur maison) vs VPS, mise à jour, sauvegarde.
- Dimensionnement de référence (40 utilisateurs) : 4 vCPU, 8 Go RAM, SSD 100 Go + stockage fichiers, **upload ≥ 500 Mb/s (idéalement 1 Gb/s symétrique)**, IPv4 publique. La bande passante est le facteur limitant (un stream 1080p60 vu par 10 personnes ≈ 80 Mb/s sortants).
- Images Docker multi-arch (amd64 + arm64) publiées sur GHCR par la CI.

---

## 9. Conventions de code et de travail

### Langue
- **Code, identifiants, commentaires, messages de commit, README, docs : en anglais** (projet open source international).
- Échanges avec moi (le mainteneur) : en français.

### Rust
- `cargo fmt`, `cargo clippy --all-targets --all-features -- -D warnings` doivent passer.
- Erreurs : `thiserror` dans les bibliothèques, `anyhow` uniquement dans les binaires. Pas de `unwrap()`/`expect()` dans le code serveur hors tests et invariants documentés.
- Logs : `tracing` (structuré), niveau configurable.
- Async : `tokio` partout.
- API REST documentée en OpenAPI (`utoipa`).

### Front
- TypeScript strict, pas de `any`.
- `pnpm` comme gestionnaire de paquets.
- Composants accessibles (navigation clavier, contrastes, lecteurs d'écran).
- Thème sombre et clair ; i18n prête dès le début (anglais + français).
- **Toute API du navigateur utilisée dans l'UI doit être vérifiée comme disponible dans les trois webviews** (WKWebView sur macOS, WebView2 sur Windows, WebKitGTK sur Linux) avant d'être employée. `window.alert`, `confirm` et `prompt` sont interdits (WKWebView et WebKitGTK ne les affichent pas : `confirm` renvoie `false` sans rien montrer) ; utiliser `lib/ConfirmDialog.svelte`. Un test fait échouer la CI s'ils réapparaissent.
- Aucune action ne doit échouer en silence : chaque bouton aboutit à une confirmation ou à une erreur lisible, y compris quand le rechargement qui suit échoue.

### Tests
- Unitaires dans chaque crate.
- Intégration serveur avec une vraie base PostgreSQL (testcontainers ou service Docker en CI).
- Test « deux clients » headless dans `client-core` : création de comptes, ajout d'ami, échange de messages chiffrés, vérification que le serveur ne stocke que du chiffré.
- Tests de propriété (`proptest`) sur la sérialisation et la crypto.
- Tests de composant de l'UI (`@testing-library/svelte` + `jsdom`) pour chaque écran qui déclenche une action : la commande Tauri attendue est appelée, le succès et l'échec sont affichés.
- Une fonctionnalité n'est pas terminée sans tests.
- Base de test partagée : les tests qui lancent la purge du serveur (`purge::purge`, qui agit sur toute la base) tournent dans leur propre binaire (`crates/e2e-tests/tests/purges.rs`), un à la fois ; une mesure e2e ne compte jamais des lignes que la purge peut effacer (l'epoch du groupe plutôt que les commits stockés). Un test e2e qui échoue affiche les transitions du moteur (`sync transition`). Un test qui échoue une fois sans explication est analysé jusqu'à sa cause avant toute modification du test.
- Migrations du store local : toute migration qui reconstruit une table (création, copie, suppression, renommage) ajoute un test qui compte les lignes avant et après (décision du 2026-12-14, relecture du plan v2 de la tâche 11) ; un déclencheur n'arrête pas le DDL.

### Git
- Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `security:`).
- Petits commits cohérents ; une branche par jalon ou fonctionnalité.
- Ne jamais committer de secrets, de `.env` ou de données réelles.

### Commandes utiles
```bash
# Rust (la toolchain est épinglée par rust-toolchain.toml ; protoc n'est pas requis)
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo deny check

# UI (workspace pnpm dans apps/desktop, paquet tavern-ui)
cd apps/desktop && pnpm install
pnpm --filter tavern-ui check
pnpm --filter tavern-ui test
pnpm --filter tavern-ui build

# Client desktop
cd apps/desktop && pnpm tauri dev

# Instance complète (server + postgres + livekit + caddy)
cd deploy && ./scripts/init.sh        # crée .env, Caddyfile, livekit.yaml et les secrets (--dev pour un test local)
docker compose up -d
curl https://<TAVERN_DOMAIN>/health
./scripts/create-admin.sh             # code d'invitation du premier administrateur

# Pile de développement : serveur sur http://localhost:8080, Postgres sur localhost:5432
# (init.sh --dev écrit COMPOSE_FILE dans .env : toutes les commandes compose incluent alors la surcharge de dév)
cd deploy && ./scripts/init.sh --dev && ./scripts/build.sh && docker compose up -d
curl http://localhost:8080/version    # "commit" doit être le commit courant

# Tests d'intégration et de bout en bout : base dédiée tavern_test dans le PostgreSQL de la pile de dév
# (test-db.sh la crée et affiche son URL ; les tests refusent toute base dont le nom ne finit pas par _test,
# la base de l'instance et ses comptes de test manuel ne sont donc jamais touchés)
TAVERN_TEST_DATABASE_URL=$(./deploy/scripts/test-db.sh) \
  cargo test --package tavern-server --package tavern-e2e-tests -- --ignored
./deploy/scripts/test-db.sh --reset   # avant chaque suite e2e complète en local : supprime tavern_test et les bases tavern_*_test restées en place (jamais la base de l'instance, vérifié par le nom), puis recrée tavern_test vide ; jamais pendant une suite de tests (WITH (FORCE) la couperait)

# Plusieurs clients sur la même machine (un profil de trousseau = un compte et un appareil)
cd apps/desktop && pnpm tauri dev     # premier client, à laisser tourner
pnpm client bob                       # chaque client supplémentaire, dans un autre terminal
pnpm client alice-2                   # (le titre de la fenêtre indique le profil ; à relancer après un changement Rust)

# Mesure Argon2id (durée et mémoire rendue)
cargo run --release --package tavern-crypto --example argon2_memory

# Sauvegarde / restauration
cd deploy && ./scripts/backup.sh && ./scripts/restore.sh backups/<archive>.tar.gz
```

### CI (GitHub Actions)
- Sur chaque push et chaque PR : fmt, clippy, tests, `cargo deny`, `pnpm check`, Miri, image Docker, build Tauri **sur Windows, macOS et Linux** (dépôt public depuis le 2026-11-24 : plus de build quotidien ni de job `gate`). Relance manuelle : `gh workflow run ci.yml --ref main`.
- Un changement qui ne touche que la documentation (`docs/**`, `*.md`, sauf `docs/database-schema.md` lu par un test) ne lance pas la CI.
- Toutes les actions de tous les workflows sont épinglées par SHA complet, version en commentaire (`uses: owner/name@<sha> # vX.Y.Z`), jamais par étiquette ni branche ; Dependabot les met à jour. Les images tirées de `mirror.gcr.io` sont épinglées par condensat, sans repli sur Docker Hub, et mises à jour à la main avant chaque version (`CONTRIBUTING.md`). Les images de base de `deploy/Dockerfile` sont épinglées par condensat, étiquette écrite en entier (sans `ARG`, sinon Dependabot les saute) et mises à jour par Dependabot ; la version de Rust, exacte jusqu'au correctif, est celle de `rust-toolchain.toml` et change en même temps. GitHub n'autorise que les actions de GitHub et la liste d'actions tierces choisie, et exige l'épinglage par SHA : toute nouvelle action tierce doit être signalée au mainteneur pour être ajoutée à la liste.
- Sur tag `v*` : builds signés des installeurs (MSI/NSIS, DMG, AppImage + .deb), images Docker sur GHCR, release GitHub avec changelog.
- Mises à jour automatiques du client via le updater Tauri (signature obligatoire).

---

## 10. Licence

- Projet sous **AGPL-3.0-or-later** : les instances modifiées et exposées en réseau doivent publier leurs modifications.
- Dépendances autorisées : MIT, Apache-2.0, BSD, ISC, MPL-2.0, Zlib, Unicode, AGPL/GPL compatibles. À configurer dans `deny.toml`.
- **BlueOak-1.0.0** : acceptée pour les dépendances de développement et de test **uniquement** (décision du 2026-11-15 ; aujourd'hui `lru-cache`, tirée par `jsdom`). Jamais pour une dépendance embarquée dans le client ou le serveur.
- **`blessing` et `WTFPL`** : acceptées pour la seule crate `sqlcipher-src` (SQLite et libtomcrypt, décision du 2026-11-16, ADR 0018).
- **BSL-1.0** : acceptée pour les seules crates `clipboard-win` et `error-code`, tirées sous Windows par `arboard` (presse-papiers du client de bureau, tâche 12 ; décision du 2026-12-16). À retirer avec `arboard`, ou dès qu'il ne les tire plus (`cargo deny` le signale par l'avertissement `license-exception-not-encountered`, sans échouer : à vérifier à chaque mise à jour).
- Ajouter un en-tête SPDX (`// SPDX-License-Identifier: AGPL-3.0-or-later`) dans chaque fichier source.

---

## 11. Jalons

| Jalon | Contenu | Critère de fin |
|---|---|---|
| **M0** | Scaffolding : workspace, crates vides, app Tauri qui démarre, docker compose qui démarre, CI verte, docs squelettes, ADR initiaux | `docker compose up` + `pnpm tauri dev` fonctionnent, CI verte sur les 3 OS |
| **M1** | Comptes : OPAQUE, sessions, appareils, invitations, admin initial, TOTP | Un utilisateur s'inscrit avec un code d'invitation et se connecte depuis 2 appareils |
| **M2** | Amis + DM 1:1 chiffrés MLS, store local chiffré, multi-appareil, identité d'appareil et déconnexion (ADR 0017). Sans présence ni indicateur de frappe | Deux utilisateurs échangent des messages ; la base serveur ne contient que du chiffré (test automatisé) |
| **M3** | Présence et indicateur « en train d'écrire » (reportés de M2 le 2026-11-15, à faire en premier), puis groupes privés | Ajout/retrait de membres avec rotation de clés vérifiée |
| **M4** | Serveurs, channels textuels, catégories, rôles, permissions, modération | Kick/ban retire l'accès cryptographique |
| **M5** | Pièces jointes chiffrées, avatars, bannières, emojis personnalisés, réactions, recherche locale | |
| **M5b** | Historique sur un nouvel appareil de l'utilisateur (ADR 0009) : transfert d'appareil à appareil | Un second appareil récupère l'historique du premier sans que le serveur détienne de clé |
| **M6** | Vocal : LiveKit, E2EE via exporter MLS, channels vocaux, appels DM | Appel à 5 personnes, E2EE actif, rotation à l'arrivée/départ |
| **M7** | Webcam + partage d'écran 1080p60 sur les 3 OS | 1080p60 stable à 8 Mb/s, avec encodage matériel quand il est disponible |
| **M8** | Finitions : notifications desktop, paramètres, thèmes, i18n, updater, packaging. À étudier : test de fumée qui pilote le vrai webview (`tauri-driver` sur Linux et Windows), les tests de composant ne voyant pas les différences entre webviews | Installeurs signés publiés par la CI |
| **M9** | Durcissement : revue du threat model, fuzzing, audit des dépendances, guide d'auto-hébergement complet | |

---

## 12. Décisions ouvertes (à trancher avec le mainteneur, ne pas décider seul)

1. **Historique pour les nouveaux membres d'un channel** : tranché pour la v1 — pas d'historique antérieur, ni pour un nouveau membre ni pour un nouvel appareil (ADR 0006). Option future : partage d'historique chiffré par un membre existant (ADR à écrire).
2. **Nom définitif du projet** : reste Tavern pour l'instant.
3. **Signature de code** des installeurs (certificat Windows, compte Apple Developer pour la notarisation macOS) : reportée au M8.
4. **Rendu vidéo** : dans le webview (simple) ou natif via wgpu (plus performant) — à décider au jalon M7 après mesure.
5. **Encodeur Media Foundation** (QuickSync/AMF sous Windows) : à décider au M7 après mesure.
6. **Mécanisme d'entrée dans les channels d'un serveur** : orientation retenue — external commit autorisé par les rôles (le nouveau membre n'attend pas), arrivée toujours affichée dans le channel, plus une option « channel privé » où l'entrée exige l'ajout par un membre. Décision finale au M4.
7. **Historique sur un nouvel appareil** : ADR 0009 (proposé), transfert d'appareil à appareil au M5b ; sauvegarde chiffrée sous la clé de récupération à évaluer ensuite.
8. **Identifiant de l'application** : `io.github.julienvz.tavern`, définitif depuis le 2026-11-14 (il nomme les entrées de trousseau et, à partir de M2, le dossier de données local). Ne plus le modifier.
9. **SQLCipher et OpenSSL** : tranché le 2026-11-16 — SQLCipher via rusqlite, OpenSSL compilé dans le client sous Windows et Linux, CommonCrypto sous macOS ; `deny.toml` n'autorise `openssl-sys` que sous `libsqlite3-sys` ; contrôles en CI (ADR 0018).
10. **Mémoire Argon2id sur macOS** : tranché le 2026-11-15 — crate dédiée `tavern-argon2-memory` (zone `mmap` effacée puis démappée), `unsafe` toujours interdit dans `protocol`, `crypto` et `server` (ADR 0015).

---

## 13. Comment travailler sur ce projet

1. **Planifie avant de coder** pour toute tâche non triviale : propose un plan, attends validation si cela touche la crypto, le protocole, le schéma de base ou l'architecture.
2. **Un jalon à la fois.** Ne commence pas le suivant sans validation.
3. **Écris un ADR** (`docs/adr/NNNN-titre.md` : contexte, décision, alternatives, conséquences) pour toute décision structurante.
4. **Mets à jour la doc dans le même commit** que le code (README, `docs/`, `.env.example`, ce fichier si une décision change).
5. **Vérifie avant de déclarer terminé** : fmt, clippy, tests, build. Dis clairement ce qui n'a pas pu être testé (ex. capture d'écran sur un OS non disponible). Avant de remettre un serveur ou un client à tester à la main, relance-le depuis le build courant et vérifie que les routes ajoutées répondent : un processus démarré avant les derniers changements fait échouer le test pour une mauvaise raison. Pour la pile Docker : `./scripts/build.sh` puis `docker compose up -d`, et `GET /version` doit renvoyer dans `commit` le commit courant (sans suffixe `-dirty`) ; donne ce commit au mainteneur. Avant de déclarer un groupe de tâches ou un jalon terminé, attends que la CI du dernier commit poussé soit verte sur les trois OS.
8. **Version REST** : toute route ajoutée ou retirée incrémente `tavern_protocol::REST_MINOR_VERSION` (un test fige la liste des routes) ; c'est ce qui permet au client d'annoncer qu'une instance est plus ancienne que lui.
9. **Espace disque** : la machine du mainteneur est presque pleine. Le dossier de build est sur un volume externe depuis le 2026-11-24 : plus de seuil pour `target/`. Préviens dès que l'espace libre du disque principal passe sous **8 Go**, et avant toute opération qui consomme beaucoup d'espace sur ce disque.
10. **Expériences de charge** (décision du 2026-11-24, après un disque principal rempli par des `generate_series` massifs qui ont arrêté Docker Desktop) : aucune expérience de charge (requêtes géantes, `generate_series` massifs, boucles intensives) sans l'accord préalable du mainteneur. Une fois accordée, borne la durée, la mémoire et l'espace disque (par exemple `SET temp_file_limit` côté PostgreSQL, `timeout` côté shell), et vérifie l'espace libre du disque principal avant et pendant.
6. **Signale les risques** : si une demande affaiblit la sécurité ou le budget RAM, dis-le avant de l'implémenter.
7. Pas de code mort, pas de TODO non suivi : tout TODO référence une issue ou un jalon.
