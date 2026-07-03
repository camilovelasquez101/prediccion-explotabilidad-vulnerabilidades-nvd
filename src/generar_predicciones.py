"""
Genera predicciones de explotabilidad para un dataset de vulnerabilidades
usando el modelo LightGBM entrenado (best_model.pkl) y su encoder asociado.

Uso:
    python generar_predicciones.py --base /ruta/al/proyecto
    (o definir la variable de entorno PROJECT_BASE)

Estructura esperada dentro de --base:
    model_output/best_model.pkl
    model_output/encoder.pkl
    exploited_vulns.parquet
"""
import os
import argparse
import joblib
import pandas as pd
import numpy as np

parser = argparse.ArgumentParser(description="Genera predicciones de explotabilidad de vulnerabilidades")
parser.add_argument(
    "--base",
    default=os.environ.get("PROJECT_BASE", "."),
    help="Directorio base del proyecto (contiene model_output/ y el parquet de entrada)",
)
args = parser.parse_args()
BASE = args.base

print("Cargando modelo y encoder...")
model = joblib.load(os.path.join(BASE, "model_output", "best_model.pkl"))
enc = joblib.load(os.path.join(BASE, "model_output", "encoder.pkl"))

print("Cargando dataset...")
df = pd.read_parquet(os.path.join(BASE, "exploited_vulns.parquet"))
print(f"  {len(df):,} filas cargadas")

cats = [
    "baseSeverity", "attackVector", "attackComplexity", "privilegesRequired",
    "userInteraction", "scope", "confidentialityImpact", "integrityImpact",
    "availabilityImpact",
]
enc_cols = [c for c in cats if c in df.columns and df[c].dtype == object]

print("Valores unicos originales:")
for c in enc_cols:
    print(" ", c, "->", sorted(df[c].dropna().unique().tolist()))

df_text = df[enc_cols].copy()

df[enc_cols] = enc.transform(df[enc_cols])

feats = [
    "baseScore", "baseSeverity", "attackVector", "attackComplexity",
    "privilegesRequired", "userInteraction", "scope", "confidentialityImpact",
    "integrityImpact", "availabilityImpact",
]
print("Generando predicciones...")
df["y_pred"] = model.predict(df[feats])
df["y_prob"] = model.predict_proba(df[feats])[:, 1]

df["Anio"] = df["vulnID"].astype(str).str.extract(r"CVE-(\d{4})-").astype("Int64")


def map_col(s, mapping):
    su = s.astype(str).str.strip().str.upper()
    return su.map(mapping).fillna(s.astype(str))


df["Severidad"] = map_col(df_text["baseSeverity"], {"LOW": "Baja", "MEDIUM": "Media", "HIGH": "Alta", "CRITICAL": "Critica"})
df["VectorAtaque"] = map_col(df_text["attackVector"], {"NETWORK": "Red", "ADJACENT_NETWORK": "Red Adyacente", "LOCAL": "Local", "PHYSICAL": "Fisico"})
df["Complejidad"] = map_col(df_text["attackComplexity"], {"LOW": "Baja", "HIGH": "Alta"})
df["PrivilegiosReq"] = map_col(df_text["privilegesRequired"], {"NONE": "Ninguno", "LOW": "Bajos", "HIGH": "Altos"})
df["InteraccionUsuario"] = map_col(df_text["userInteraction"], {"NONE": "No requerida", "REQUIRED": "Requerida"})
df["Alcance"] = map_col(df_text["scope"], {"UNCHANGED": "Sin cambio", "CHANGED": "Cambiado"})
df["ImpactoConfidenc"] = map_col(df_text["confidentialityImpact"], {"NONE": "Ninguno", "LOW": "Bajo", "HIGH": "Alto"})
df["ImpactoIntegridad"] = map_col(df_text["integrityImpact"], {"NONE": "Ninguno", "LOW": "Bajo", "HIGH": "Alto"})
df["ImpactoDisponib"] = map_col(df_text["availabilityImpact"], {"NONE": "Ninguno", "LOW": "Bajo", "HIGH": "Alto"})

df["Prioridad"] = pd.qcut(df["y_prob"], q=4, labels=["4 - Baja", "3 - Media", "2 - Alta", "1 - Critica"])
df["EstadoPredicho"] = df["y_pred"].map({1: "Explotable (predicho)", 0: "No explotable (predicho)"})
df["EstadoReal"] = df["y"].map({1: "Explotada (confirmada KEV)", 0: "No confirmada"})

out_cols = [
    "vulnID", "Anio", "y", "y_pred", "y_prob", "EstadoPredicho", "EstadoReal", "Prioridad",
    "baseScore", "Severidad", "VectorAtaque", "Complejidad", "PrivilegiosReq", "InteraccionUsuario",
    "Alcance", "ImpactoConfidenc", "ImpactoIntegridad", "ImpactoDisponib",
]
out_path = os.path.join(BASE, "predicciones_dashboard.csv")
df[out_cols].to_csv(out_path, index=False, sep=";", decimal=",")
print(f"  predicciones_dashboard.csv GUARDADO ({len(df):,} filas) en {out_path}")
print("  Distribucion Prioridad:")
print(df["Prioridad"].value_counts())
print("LISTO!")
