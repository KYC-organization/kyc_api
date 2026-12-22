# Contrat d'intégration du moteur documentaire SikaID — v1.0

**Destinataire** : équipe / collaborateur en charge du moteur d'extraction documentaire (OCR / MRZ).  
**Version du contrat** : `1.0` (`contract_version = "1.0"`).  
**Document cible MVP** : Carte Nationale d'Identité (CNI) togolaise (`document_type = "national_id"`, `country = "TG"`), recto et verso.

---

## 1. Principe d'architecture et séparation des responsabilités

SikaID sépare strictement **l'extraction documentaire** (responsabilité du moteur) de **la comparaison et du verdict métier** (responsabilité du backend SikaID) :

1. Le partenaire B2B transmet à SikaID les images **recto**, **verso** et le formulaire `declared_data` de son client.
2. Le backend SikaID valide les images, les stocke en privé et appelle le moteur configuré via `VERIFICATION_ENGINE`.
3. **Le moteur ne reçoit jamais `declared_data`**, ni d'identifiant client (`company_id`, `external_reference`) : il extrait de façon indépendante et objective ce qui est lisible sur le document, afin d'éviter tout biais de confirmation.
4. Le backend SikaID compare ensuite les champs extraits avec `declared_data` en mémoire et retourne au partenaire **uniquement le verdict par champ et le verdict global** (`match`, `mismatch`, `inconclusive`, `not_provided`), jamais les valeurs extraites.

---

## 2. Entrée transmise au moteur

### 2.1 Règle absolue sur les images
- Les images sont transmises **telles que reçues** par SikaID (**octets originaux** + `content_type` détecté par *magic bytes*).
- **Aucun ré-encodage, aucune recompression et aucune conversion de format** n'est effectué côté SikaID (préservation intégrale de la qualité et de l'empreinte SHA-256).
- **Orientation EXIF** : SikaID n'applique aucune rotation avant envoi ; le moteur doit donc gérer l'orientation EXIF en mémoire lors du décodage (ex. `ImageOps.exif_transpose` après décodage `pillow-heif` / Pillow, fréquent sur les photos iPhone HEIC/JPEG).

### 2.2 Signature Python de référence (`apps/verifications/engine/base.py`)

```python
class DocumentProcessingEngine(Protocol):
    engine_name: str
    engine_version: str
    is_simulated: bool  # Doit valoir False pour le moteur réel

    def process_document(
        self,
        front_image: bytes,
        back_image: bytes | None = None,
        document_type: str = "national_id",
        country: str = "TG",
        *,
        front_content_type: str | None = None,
        back_content_type: str | None = None,
    ) -> EngineProcessingResult:
        ...
```

### 2.3 Paramètres d'entrée (équivalent JSON / HTTP si service distant)

| Paramètre | Type | Obligatoire (CNI TG) | Contraintes / valeurs autorisées |
| --- | --- | --- | --- |
| `front_image` | `bytes` (ou binaire multipart) | Oui | Octets originaux (≤ 5 Mo par face) |
| `front_content_type` | `str` | Oui | `image/jpeg`, `image/png`, `image/webp`, `image/heic`, `image/heif` |
| `back_image` | `bytes` | Oui | Octets originaux (≤ 5 Mo par face) |
| `back_content_type` | `str` | Oui | `image/jpeg`, `image/png`, `image/webp`, `image/heic`, `image/heif` |
| `document_type` | `str` | Oui | `"national_id"` (MVP) |
| `country` | `str` | Oui | Code ISO 3166-1 alpha-2 majuscule (`"TG"`) |

---

## 3. Sortie attendue du moteur (format JSON normé `v1.0`)

### 3.1 Règles générales impératives
1. **`contract_version` obligatoire** : doit valoir exactement `"1.0"`. Toute version inconnue ou absente entraîne un échec technique définitif `ENGINE_CONTRACT_MISMATCH` côté SikaID.
2. **Jamais de valeur inventée** : si un champ est absent, tronqué de manière ambiguë ou illisible, retourner `value: null` (et `confidence: null` ou `0.0`). Ne jamais halluciner ni deviner une valeur.
3. **Confiance bornée** : `confidence` doit être un flottant dans `[0.0, 1.0]` ou `null`.
4. **Dates normalisées ISO 8601** : toutes les dates extraites (recto `JJ-MM-AAAA` comme verso MRZ `AAMMJJ`) doivent être retournées au format `YYYY-MM-DD` (ou `null` si illisibles/invalides).
5. **Séparation stricte recto vs MRZ** : sur la CNI togolaise, le numéro imprimé au recto (`front_document_number`, format fictif ex. `0000-111-2222`) et le numéro encodé dans la bande MRZ au verso (`mrz_document_number`, format fictif ex. `TG0000001`) sont **deux champs distincts**. Ils doivent être retournés dans deux clés séparées.
   - **Règle métier SikaID** : le numéro déclaré par le partenaire (`declared_data.document_number`) est comparé **exclusivement** à `front_document_number` (égalité exacte après retrait des espaces et tirets). Le champ `mrz_document_number` sert uniquement aux contrôles internes de cohérence et de checksums ICAO de la bande MRZ.

### 3.2 Schéma JSON de sortie (exemple 100 % fictif)

```json
{
  "contract_version": "1.0",
  "engine_name": "sikaid_ocr_tg",
  "engine_version": "1.0.0",
  "is_simulated": false,
  "fields": {
    "front_document_number": {
      "value": "0000-111-2222",
      "confidence": 0.98,
      "source": "front"
    },
    "last_name": {
      "value": "EXÉMPLETEST",
      "confidence": 0.96,
      "source": "front"
    },
    "first_names": {
      "value": "Prénom Démo-Un",
      "confidence": 0.95,
      "source": "front"
    },
    "date_of_birth": {
      "value": "1990-01-01",
      "confidence": 0.97,
      "source": "front"
    },
    "sex": {
      "value": "M",
      "confidence": 0.99,
      "source": "front"
    },
    "place_of_birth": {
      "value": "Ville-Démo",
      "confidence": 0.91,
      "source": "front"
    },
    "profession": {
      "value": "Profession-Démo",
      "confidence": 0.88,
      "source": "front"
    },
    "issue_date": {
      "value": "2020-01-01",
      "confidence": 0.94,
      "source": "front"
    },
    "expiry_date": {
      "value": "2030-01-01",
      "confidence": 0.96,
      "source": "front"
    },
    "mrz_document_number": {
      "value": "TG0000001",
      "confidence": 0.99,
      "source": "mrz"
    },
    "mrz_last_name": {
      "value": "EXEMPLETEST",
      "confidence": 0.99,
      "source": "mrz"
    },
    "mrz_first_names": {
      "value": "PRENOM DEMO UN",
      "confidence": 0.98,
      "source": "mrz"
    },
    "mrz_date_of_birth": {
      "value": "1990-01-01",
      "confidence": 0.99,
      "source": "mrz"
    },
    "mrz_sex": {
      "value": "M",
      "confidence": 0.99,
      "source": "mrz"
    },
    "mrz_expiry_date": {
      "value": "2030-01-01",
      "confidence": 0.99,
      "source": "mrz"
    },
    "mrz_nationality": {
      "value": "TGO",
      "confidence": 0.99,
      "source": "mrz"
    }
  },
  "mrz": {
    "format": "TD1",
    "lines": [
      "IDTGOTG00000012<<<<<<<<<<<<<<<",
      "9001011M3001019TGO<<<<<<<<<<<2",
      "EXEMPLETEST<<PRENOM<DEMO<UN<<<"
    ],
    "checksums": {
      "document_number_valid": true,
      "date_of_birth_valid": true,
      "expiry_date_valid": true,
      "composite_valid": true,
      "all_valid": true
    }
  },
  "quality": {
    "front_readable": true,
    "back_readable": true,
    "blur_score": 0.92,
    "glare_detected": false,
    "overall_score": 0.94,
    "warnings": []
  },
  "errors": []
}
```

### 3.3 Référentiel des champs CNI togolaise

| Clé dans `fields` | Source | Format attendu | Utilisation côté SikaID |
| --- | --- | --- | --- |
| `front_document_number` | Recto | Texte tel que lu (ex. fictif `0000-111-2222`) | **Obligatoire** — comparé exactement à `declared_data.document_number` (hors espaces/tirets) |
| `last_name` | Recto | Texte (accents préservés si lisibles) | **Obligatoire** — comparé à `declared_data.last_name` + croisé avec `mrz_last_name` |
| `first_names` | Recto | Texte (accents préservés si lisibles) | **Obligatoire** — comparé à `declared_data.first_names` + croisé avec `mrz_first_names` |
| `date_of_birth` | Recto | ISO 8601 `YYYY-MM-DD` (issu de `JJ-MM-AAAA`) | **Obligatoire** — comparé à `declared_data.date_of_birth` + croisé avec `mrz_date_of_birth` |
| `expiry_date` | Recto | ISO 8601 `YYYY-MM-DD` | Non bloquant — comparé à `declared_data.expiry_date` + croisé avec `mrz_expiry_date` |
| `sex` | Recto | `"M"` ou `"F"` | Non bloquant — comparé à `declared_data.sex` + croisé avec `mrz_sex` |
| `place_of_birth` | Recto | Texte | Non bloquant — comparé à `declared_data.place_of_birth` |
| `profession` | Recto | Texte | Extrait (non comparé dans le MVP) |
| `issue_date` | Recto | ISO 8601 `YYYY-MM-DD` (issu de `Fait le`) | Extrait (non comparé dans le MVP) |
| `mrz_document_number` | Verso MRZ | Alphanumérique (ligne 1 TD1) | **Cohérence / checksums MRZ uniquement** (jamais comparé directement au numéro déclaré) |
| `mrz_last_name` | Verso MRZ | Majuscules ASCII (ligne 3 TD1) | Croisement recto / MRZ |
| `mrz_first_names` | Verso MRZ | Majuscules ASCII séparées par espace (ligne 3 TD1) | Croisement recto / MRZ (tolérant la troncature TD1 à 30 caractères) |
| `mrz_date_of_birth` | Verso MRZ | ISO 8601 `YYYY-MM-DD` (issu de `AAMMJJ`) | Croisement recto / MRZ |
| `mrz_sex` | Verso MRZ | `"M"` ou `"F"` | Croisement recto / MRZ |
| `mrz_expiry_date` | Verso MRZ | ISO 8601 `YYYY-MM-DD` (issu de `AAMMJJ`) | Croisement recto / MRZ |
| `mrz_nationality` | Verso MRZ | Code ISO 3 lettres (ex. `"TGO"`) | Contrôle de cohérence MRZ |

> **Note sur les checksums MRZ** : même si le moteur fournit `mrz.checksums`, le backend SikaID recalcule de façon indépendante les sommes de contrôle ICAO 9303 TD1 lorsque `mrz.lines` est renseigné. Un checksum invalide ou un désaccord recto/MRZ sur un champ place ce champ en `inconclusive` (jamais `mismatch`).

### 3.4 Gestion des erreurs (`errors`)

Chaque entrée de `errors` suit la structure :
```json
{
  "code": "DOCUMENT_UNREADABLE",
  "message": "Front image is too blurry to extract fields.",
  "retryable": false
}
```
- `retryable: true` (ou levée de `TransientProcessingError`) : erreur technique temporaire (timeout interne, surcharge GPU/CPU, indisponibilité momentanée) -> SikaID planifie une reprise Celery bornée.
- `retryable: false` (ou levée de `PermanentProcessingError`) : document corrompu, non reconnu, non pris en charge -> SikaID bascule en `failed` sans reprise.
- **Interdiction absolue** : `message` ne doit contenir **aucune donnée personnelle**, aucun texte OCR brut, aucun chemin de fichier.
- Si l'image est lisible partiellement (certains champs flous), **ne pas lever d'erreur** : retourner un résultat normal avec `value: null` ou une `confidence` basse sur les champs douteux afin que SikaID renvoie `inconclusive`.

---

## 4. Exigences obligatoires de sécurité, vie privée et performance

1. **Zéro journalisation de données personnelles** : aucun log applicatif, métrique, trace d'exception ou événement de télémétrie ne doit contenir les images, les octets base64, les valeurs extraites, le numéro de CNI ou les lignes MRZ.
2. **Zéro persistance / zéro copie** : le moteur traite les images exclusivement en mémoire vive. Aucun fichier temporaire conservé sur disque, aucun cache externe, aucun envoi vers un SaaS tiers non autorisé.
3. **Temps d'exécution borné** : compatible avec les limites worker SikaID (`VERIFICATION_TASK_SOFT_TIME_LIMIT = 60` s, `VERIFICATION_TASK_TIME_LIMIT = 120` s ; cible recommandée < 10 s par document).
4. **Déterminisme** : pour deux appels identiques sur les mêmes octets, le moteur doit retourner des champs et scores reproductibles.
5. **Branchement** : le moteur sera enregistré dans `apps/verifications/engine/registry.py` et activé via la variable d'environnement `VERIFICATION_ENGINE`.

---

## 5. Questions ouvertes à confirmer avec le collaborateur

1. **Mode d'intégration** : le moteur sera-t-il livré sous forme de package Python importable directement dans le worker Celery ou sous forme de service HTTP interne (protocole, authentification interne, latence p95, taille maximale de requête) ?
2. **Relation `front_document_number` / `mrz_document_number`** : sur les différentes générations de CNI togolaises, ces deux numéros sont-ils toujours indépendants ou existe-t-il une règle de correspondance selon la série/année d'émission ?
3. **Dates MRZ (`AAMMJJ`)** : le moteur garantit-il la conversion en ISO 8601 `YYYY-MM-DD`, et quelle règle de pivot de siècle utilise-t-il pour distinguer `19xx` et `20xx` sur `date_of_birth` vs `expiry_date` ?
4. **Calibration de `confidence`** : les scores `0..1` sont-ils disponibles champ par champ, et quels seuils de confiance recommandez-vous sur votre jeu de validation pour `document_number`/`date_of_birth` (défaut SikaID : `0.85`) et les noms (défaut SikaID : `0.80`) ?
5. **Formats et orientation** : le moteur décode-t-il nativement `image/webp`, `image/heic` et `image/heif` en RAM (ex. `pillow-heif` + `exif_transpose`) en plus de JPEG/PNG ? Gère-t-il la rotation automatique (90°/180°/270°) et la détection de faces inversées (`front`/`back` échangés) ?
6. **MRZ absente ou illisible** : si la bande MRZ au verso est usée mais le recto parfaitement lisible, le moteur renvoie-t-il `mrz: null` + `quality.back_readable: false` (permettant à SikaID de traiter selon la confiance du recto ou de marquer `inconclusive`) ?
7. **Accents et troncature TD1** : le recto préserve-t-il les accents (`É`, `È`, `À`, etc.) alors que la MRZ est en ASCII pur ? Comment le moteur signale-t-il une troncature de prénoms longs sur la ligne 3 (30 caractères) ?
8. **Ressources et concurrence** : quelle empreinte RAM/CPU/GPU par appel et le moteur supporte-t-il plusieurs workers concurrents (`CELERY_WORKER_CONCURRENCY`) sans contention excessive ?
