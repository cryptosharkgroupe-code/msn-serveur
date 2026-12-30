# M.S.N — serveur (Python bibliothèque standard, zéro dépendance)
FROM python:3.12-slim

WORKDIR /app
COPY server.py index.html ./

# La base msn.db vit dans /app (disque éphémère chez l'hébergeur gratuit :
# les comptes vitaux sont resemés au démarrage depuis l'environnement).
RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

# PORT est fourni par l'hébergeur ; MSN_HOST doit écouter partout.
ENV MSN_HOST=0.0.0.0
EXPOSE 10000

CMD ["python", "server.py"]
