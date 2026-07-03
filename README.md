# Predicción de Explotabilidad de Vulnerabilidades (NVD + CISA KEV)

Pipeline de Big Data y Machine Learning para predecir la probabilidad de que una vulnerabilidad de software (CVE) sea explotada activamente, combinando 15 años de histórico de la **National Vulnerability Database (NVD)** con el catálogo **CISA Known Exploited Vulnerabilities (KEV)**.

Proyecto desarrollado como Trabajo de Fin de Máster (TFM).

## Contexto

Cada año se publican decenas de miles de nuevas vulnerabilidades (CVE), pero solo una fracción muy pequeña llega a ser explotada activamente. Priorizar cuáles remediar primero es un problema real de ciberseguridad. Este proyecto construye un pipeline end-to-end que:

1. Ingiere y procesa el histórico completo de la NVD (2010–2026, ~200.000 registros) usando procesamiento distribuido.
2. Cruza cada CVE con el catálogo KEV de CISA para etiquetar cuáles fueron explotadas realmente (variable objetivo).
3. Entrena y compara varios modelos de clasificación para predecir la probabilidad de explotación a partir de las métricas CVSS v3.1.
4. Persiste el mejor modelo para generar predicciones y priorización sobre nuevas vulnerabilidades.

## Arquitectura del pipeline

```
NVD (JSON, S3)  ──┐
                   ├─▶  Databricks + PySpark  ──▶  Parquet/CSV  ──▶  Modelado (Python/scikit-learn/LightGBM)  ──▶  Modelo + predicciones
CISA KEV (JSON) ──┘
```

- **Ingesta y ETL distribuido**: Apache Spark / Databricks, lectura desde Amazon S3, `explode` de estructuras anidadas, `Window functions` para quedarse con el score más alto por CVE, `join` con el catálogo KEV para etiquetar target.
- **Modelado**: limpieza, codificación de variables categóricas (Ordinal Encoding), balanceo de clases (undersampling, dado un desbalance de ~129:1), y comparación de tres algoritmos: Regresión Logística, Random Forest y LightGBM, con validación cruzada de 5 folds.
- **Selección de variables**: módulo propio (`FeatureSelector`) para identificar variables con alta correlación, baja importancia o varianza nula.
- **Explicabilidad**: análisis de importancia de variables sobre el modelo ganador.
- **Persistencia**: modelo, encoder y metadatos serializados para uso en inferencia.

## Resultados

Comparación de los tres modelos evaluados (validación cruzada, 5 folds):

| Modelo | ROC-AUC (CV, 5-fold) | Balanced Accuracy (CV) | Sensibilidad (CV) |
|---|---|---|---|
| **LightGBM (seleccionado)** | **0.764 ± 0.015** | 0.711 ± 0.016 | 0.763 ± 0.031 |
| Random Forest | 0.757 ± 0.013 | 0.707 ± 0.013 | 0.795 ± 0.044 |
| Regresión Logística | 0.747 ± 0.008 | 0.707 ± 0.010 | 0.772 ± 0.023 |

Métricas del modelo final (LightGBM) sobre el conjunto de test:

| Métrica | Valor |
|---|---|
| Accuracy | 0.684 |
| Precisión | 0.620 |
| Sensibilidad (Recall) | 0.746 |
| Especificidad | 0.634 |
| Balanced Accuracy | 0.690 |
| F1-score | 0.677 |
| ROC-AUC | 0.748 |

Variables utilizadas: `baseScore`, `baseSeverity`, `attackVector`, `attackComplexity`, `privilegesRequired`, `userInteraction`, `scope`, `confidentialityImpact`, `integrityImpact`, `availabilityImpact` (todas derivadas de CVSS v3.1).

## Estructura del repositorio

```
├── notebooks/
│   ├── 01_etl_databricks_pyspark.ipynb   # Ingesta NVD/KEV desde S3, ETL distribuido con PySpark (Databricks)
│   └── 02_modelado_ml.ipynb              # EDA, balanceo, entrenamiento, CV, selección del modelo final
├── src/
│   ├── feature_selector.py               # Selección de variables (missing, colinealidad, importancia)
│   └── generar_predicciones.py           # Script de inferencia batch con el modelo persistido
├── model/
│   ├── best_model.pkl                    # Modelo LightGBM entrenado
│   ├── encoder.pkl                       # Encoder de variables categóricas
│   └── model_metadata.json               # Métricas e hiperparámetros del modelo
├── requirements.txt
└── LICENSE
```

## Tecnologías

Python · Apache Spark (PySpark) · Databricks · Amazon S3 · scikit-learn · LightGBM · imbalanced-learn · pandas

## Cómo reproducir

El notebook `01_etl_databricks_pyspark.ipynb` está pensado para ejecutarse en un entorno **Databricks** con acceso a un bucket S3 propio. Las credenciales de AWS se gestionan mediante [Databricks Secrets](https://docs.databricks.com/en/security/secrets/index.html) (nunca en texto plano):

```bash
databricks secrets create-scope --scope aws-nvd
databricks secrets put --scope aws-nvd --key access-key
databricks secrets put --scope aws-nvd --key secret-key
```

El notebook `02_modelado_ml.ipynb` y los scripts en `src/` se ejecutan localmente:

```bash
pip install -r requirements.txt
python src/generar_predicciones.py --base /ruta/a/tu/proyecto
```

## Fuentes de datos

- [National Vulnerability Database (NVD)](https://nvd.nist.gov/) — NIST
- [Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — CISA

## Autor

Camilo Velásquez — Trabajo de Fin de Máster

## Licencia

Este proyecto se distribuye bajo licencia MIT (ver `LICENSE`). El uso de los datos de NVD y CISA KEV está sujeto a sus respectivos términos (datos públicos del gobierno de EE. UU.).
