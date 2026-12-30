# M.S.N — serveur hébergé (pont Render)

Serveur M.S.N (Python, bibliothèque standard) + page de l'appli.
Déployé comme service web Docker chez Render (plan gratuit).

Variables d'environnement requises chez l'hébergeur :
- MSN_REVIEW_EMAIL, MSN_REVIEW_CODE, MSN_REVIEW_PASSWORD : compte de
  revue Apple, resemé à chaque démarrage (base éphémère).
- MSN_ADMIN_EMAIL, MSN_ADMIN_CODE, MSN_ADMIN_PASSWORD : compte
  créatrice de cette instance, resemé de la même façon.
- PORT est fourni par l'hébergeur ; MSN_HOST=0.0.0.0 (Dockerfile).

Aucun secret dans ce dépôt : tout passe par l'environnement.
