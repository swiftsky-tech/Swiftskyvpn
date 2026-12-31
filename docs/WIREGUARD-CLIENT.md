# Utiliser une configuration WireGuard avec SwiftSky VPN

SwiftSky VPN ne fournit aucun serveur, compte, clé ou abonnement. L'application agit comme client : l'utilisateur doit disposer d'un serveur WireGuard existant et de ses paramètres fournis par son administrateur ou fournisseur.

## Champs requis dans l'application

Créer une configuration avec le protocole **WireGuard** et renseigner :

- **Hôte et port** : endpoint du serveur WireGuard.
- **Adresse locale** : adresse attribuée au client, avec son préfixe CIDR (par exemple une valeur fournie par l'administrateur).
- **Clé publique du pair** : clé publique WireGuard du serveur.
- **Clé privée** : clé privée du client, saisie dans le champ secret. Elle est chiffrée avec AES-GCM et une clé Android Keystore ; elle n'est pas ajoutée au fichier `.swift` en clair.
- **DNS** : facultatif, selon les paramètres fournis par l'administrateur.

Les routes autorisées utilisent par défaut `0.0.0.0/0, ::/0`. Le keepalive persistant utilise par défaut `25` secondes. Ces valeurs doivent être adaptées aux consignes du serveur si nécessaire.

## Connexion

1. Créer et enregistrer le brouillon `.swift`.
2. Sélectionner ce profil sur l'écran Connexion.
3. Appuyer sur Connecter et accepter l'autorisation VPN Android.
4. Le client natif WireGuard valide la configuration et tente d'établir le tunnel vers l'endpoint indiqué.

Un profil local valide ne garantit pas que le serveur soit accessible : une clé, une adresse ou un endpoint erroné, un pare-feu, un DNS ou un serveur indisponible peuvent empêcher la connexion.

## Protocoles

Le moteur natif intégré dans cette version est **WireGuard**. OpenVPN, SSH, VLESS, VMess et Trojan peuvent encore être enregistrés comme brouillons, mais leurs moteurs de connexion ne sont pas intégrés. L'interface ne doit pas présenter ces profils comme connectés.

## Confidentialité

- Les fichiers `.swift` sont conservés dans le stockage privé de l'application.
- Les secrets sont stockés séparément dans des fichiers chiffrés avec AES-GCM.
- La clé AES est conservée dans Android Keystore.
- Les secrets ne sont pas exposés au JavaScript de la WebView pour lecture ; seule la sauvegarde est exposée au pont JavaScript.
- La suppression d'un profil supprime également son fichier secret associé.

La protection au repos ne protège pas contre un appareil compromis ou un processus d'application déjà compromis. Ne partagez jamais vos clés privées.
