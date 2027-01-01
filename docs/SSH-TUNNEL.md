# Tunnel SSH dans SwiftSky VPN

SwiftSky n'intègre aucun serveur SSH, compte, mot de passe, clé privée ni abonnement. Le client se connecte uniquement à l'hôte et au compte fournis par l'utilisateur.

## Fonctionnement actuel

Le moteur SSH ouvre un transfert dynamique de ports SSH (SOCKS5) sur une adresse de bouclage locale :

- écoute sur `127.0.0.1` uniquement ;
- port local attribué automatiquement par Android ;
- authentification par mot de passe ou clé privée SSH ;
- contrôle obligatoire de l'empreinte de clé d'hôte `SHA256:` avant l'authentification ;
- arrêt de la session lors de la déconnexion.

**Limite importante :** ce moteur établit un proxy SOCKS5 local. Il ne crée pas de TUN Android et ne redirige donc pas automatiquement tout le trafic de l'appareil. L'état « tunnel SSH connecté » ne signifie pas que tout le téléphone est protégé par un VPN système. Les applications doivent pouvoir être configurées pour utiliser le proxy SOCKS5 local, ou un composant de routage TUN-vers-SOCKS devra être ajouté dans une évolution séparée.

## Configuration

Dans « Créer config » :

1. Choisir **SSH Tunnel**.
2. Saisir l'hôte et le port SSH (22 par défaut).
3. Saisir le nom d'utilisateur.
4. Choisir `password` ou `private_key` dans la méthode d'authentification.
5. Saisir l'empreinte de clé d'hôte affichée par l'administrateur du serveur au format OpenSSH `SHA256:...`.
6. Enregistrer le mot de passe ou la clé privée dans le champ secret correspondant.

L'empreinte doit être obtenue par un canal fiable auprès de l'administrateur du serveur. SwiftSky refuse les clés d'hôte dont l'empreinte ne correspond pas à celle épinglée. Les clés privées chiffrées par passphrase ne sont pas encore prises en charge.

## Transport SSH avec payload personnalisé

Le moteur propose maintenant deux modes :

- **SSH Direct** : connexion TCP directe à l'hôte SSH.
- **SSH Payload personnalisé** : ouverture TCP vers l'hôte SSH ou vers un proxy facultatif, puis envoi du texte payload avant la négociation SSH.

Champs disponibles dans le fichier .swift sous settings :

- transportMode : direct ou payload ;
- payload : texte brut du payload (maximum 8192 caractères) ;
- proxyHost et proxyPort : destination TCP facultative pour envoyer le payload.

Variables remplacées dans le payload : [host], [port], [host_port], [crlf], [lf], [protocol] et [method]. Le moteur ne modifie pas le reste du texte fourni.

**Limites actuelles :** cette première prise en charge envoie un payload brut sur TCP. Elle ne prend pas encore en charge les transports TLS/SNI, les négociations multi-étapes spécifiques à certains opérateurs, ni les formats propriétaires complets de HTTP Custom ou NPV Tunnel. Le résultat dépend aussi du serveur/proxy et de la syntaxe exacte du payload. Ne colle jamais de mot de passe ou de clé privée dans le champ payload.

## Secrets

Les mots de passe et clés privées sont enregistrés séparément du fichier `.swift` et chiffrés avec AES-GCM à l'aide d'une clé Android Keystore. La protection au repos ne protège pas contre un appareil compromis ou un processus d'application compromis.

## Dépannage

- Vérifier l'hôte, le port et l'accès réseau au serveur.
- Vérifier le nom d'utilisateur et la méthode d'authentification.
- Comparer l'empreinte SHA256 avec celle communiquée par l'administrateur.
- Vérifier que le compte autorise le transfert TCP dynamique (SOCKS).
- Aucun test de connexion réelle ne peut être garanti sans un serveur et des identifiants valides fournis par l'utilisateur.
