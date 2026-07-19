import json
import os

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import train_test_split

from feature_extractor import extract_url_features


DATASET_PATH = "data/phishing_dataset.csv"
MODEL_DIR = "model"
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.pkl")
FEATURE_COLUMNS_PATH = os.path.join(MODEL_DIR, "feature_columns.pkl")
METRICS_PATH = os.path.join(MODEL_DIR, "model_metrics.json")


def load_dataset():
    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(
            f"Dataset not found at {DATASET_PATH}. Please create data/phishing_dataset.csv"
        )

    df = pd.read_csv(DATASET_PATH)

    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset must contain 'url' and 'label' columns.")

    df = df.dropna(subset=["url", "label"])
    df["label"] = df["label"].astype(int)

    return df


def build_feature_dataframe(urls):
    feature_rows = []

    for url in urls:
        features = extract_url_features(str(url))
        feature_rows.append(features)

    return pd.DataFrame(feature_rows)


def train_model():
    print("Loading dataset...")
    df = load_dataset()

    print(f"Dataset loaded successfully. Total rows: {len(df)}")

    print("Extracting URL features...")
    X = build_feature_dataframe(df["url"])
    y = df["label"]

    feature_columns = list(X.columns)

    print("Feature extraction completed.")
    print(f"Total features: {len(feature_columns)}")

    stratify_value = y if y.nunique() == 2 and y.value_counts().min() >= 2 else None

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.30,
        random_state=42,
        stratify=stratify_value,
    )

    print("Training Random Forest model...")

    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        class_weight="balanced",
    )

    model.fit(X_train, y_train)

    print("Model training completed.")

    print("Evaluating model...")
    y_pred = model.predict(X_test)

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred, zero_division=0)
    recall = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    confusion = confusion_matrix(y_test, y_pred).tolist()

    metrics = {
        "modelName": "Random Forest Classifier",
        "datasetRows": int(len(df)),
        "totalFeatures": int(len(feature_columns)),
        "accuracy": round(float(accuracy) * 100, 2),
        "precision": round(float(precision) * 100, 2),
        "recall": round(float(recall) * 100, 2),
        "f1Score": round(float(f1) * 100, 2),
        "confusionMatrix": confusion,
        "features": feature_columns,
    }

    os.makedirs(MODEL_DIR, exist_ok=True)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(feature_columns, FEATURE_COLUMNS_PATH)

    with open(METRICS_PATH, "w") as file:
        json.dump(metrics, file, indent=2)

    print("\nModel trained successfully!")
    print(f"Accuracy: {metrics['accuracy']}%")
    print(f"Precision: {metrics['precision']}%")
    print(f"Recall: {metrics['recall']}%")
    print(f"F1 Score: {metrics['f1Score']}%")
    print(f"\nModel saved to: {MODEL_PATH}")
    print(f"Feature columns saved to: {FEATURE_COLUMNS_PATH}")
    print(f"Metrics saved to: {METRICS_PATH}")


if __name__ == "__main__":
    train_model()