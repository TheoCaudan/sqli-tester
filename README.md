# SQL Injection Tester

Script Rust pour tester les vulnérabilités SQL Injection sur des paramètres de formulaires web.

## Prérequis

- Rust 1.70+ et Cargo
- Proxy Burp Suite configuré sur le port 8080

## Installation

cargo build --release

## Usage

./target/release/sqli-tester   [autres_champs=valeur ...]


## Exemples

./sqli-tester http://example.com/login.php username password=test123

./sqli-tester http://example.com/profile.php id

./sqli-tester http://example.com/search.php query category=all


## Détection

Le script teste deux types d'injection :
- **Boolean-based** : compare les réponses entre payloads TRUE/FALSE
- **Time-based** : injecte des délais avec SLEEP()

Analyse automatique :
- Codes HTTP (200, 401, 403, 500...)
- Messages d'erreur SQL
- Différences de taille de réponse
- Délais anormaux

## Configuration

Proxy : `http://127.0.0.1:8080` (Burp Suite)

## Logique de détection

Le script détermine la vulnérabilité en analysant :

1. **Changements de statut HTTP** entre baseline et payloads
2. **Apparition d'erreurs 5xx** après injection (erreur SQL probable)
3. **Messages d'erreur SQL** dans le corps des réponses
4. **Différences de taille** entre réponses TRUE et FALSE
5. **Délais significatifs** sur les payloads time-based (>4s)