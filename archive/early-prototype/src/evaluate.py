import argparse
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score

def preprocess_features(df, feature_cols):
    X = df.copy()
    for col in feature_cols:
        if col in X.columns:
            if pd.api.types.is_datetime64_any_dtype(X[col]):
                X[col] = X[col].astype('int64') // 10**9
            else:
                X[col] = X[col].astype('category').cat.codes
            X[col] = pd.to_numeric(X[col], errors='coerce').fillna(-1).astype(np.float64)
        else:
            X[col] = -1.0
    return X[feature_cols]

def evaluate(model_path, test_path):
    print(f"Loading model artifact from {model_path}...")
    artifact = joblib.load(model_path)
    clf = artifact["model"]
    feature_cols = artifact["feature_cols"]

    print(f"Loading test dataset from {test_path}...")
    test_df = pd.read_parquet(test_path)
    y_test = test_df['label'].values

    X_test = preprocess_features(test_df, feature_cols)

    test_preds = clf.predict(X_test)
    test_probs = clf.predict_proba(X_test)[:, 1] if hasattr(clf, "predict_proba") else test_preds

    print("\n================ TEST SET EVALUATION ================")
    print(classification_report(y_test, test_preds, digits=4))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, test_preds))
    if len(np.unique(y_test)) > 1:
        print(f"ROC-AUC Score: {roc_auc_score(y_test, test_probs):.4f}")

    if 'attack_type' in test_df.columns:
        print("\n--- Breakdown by Attack Type ---")
        test_df['pred'] = test_preds
        attacks = test_df[test_df['label'] == 1]
        for atk, group in attacks.groupby('attack_type'):
            detected = (group['pred'] == 1).sum()
            total = len(group)
            print(f"{atk:12s}: {detected}/{total} detected ({detected/total*100:.1f}%)")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--test", required=True)
    args = parser.parse_args()
    evaluate(args.model, args.test)
