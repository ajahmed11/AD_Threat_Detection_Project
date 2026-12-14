import os
import argparse
import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, roc_auc_score

def preprocess_features(df, drop_cols):
    X = df.drop(columns=[col for col in drop_cols if col in df.columns]).copy()
    
    for col in X.columns:
        if pd.api.types.is_datetime64_any_dtype(X[col]):
            X[col] = X[col].astype('int64') // 10**9
        else:
            # Convert object/category columns to integer categorical codes
            X[col] = X[col].astype('category').cat.codes
            
        # Ensure strict conversion to float64 for scikit-learn compatibility
        X[col] = pd.to_numeric(X[col], errors='coerce').fillna(-1).astype(np.float64)
            
    return X

def train(train_path, val_path, model_dir):
    print(f"Loading data from {train_path} and {val_path}...")
    train_df = pd.read_parquet(train_path)
    val_df = pd.read_parquet(val_path)

    drop_cols = ['label', 'attack_type', 'run_id', 'timestamp']

    y_train = train_df['label'].values
    y_val = val_df['label'].values

    X_train = preprocess_features(train_df, drop_cols)
    X_val = preprocess_features(val_df, drop_cols)

    # Ensure identical columns between train and validation splits
    X_train, X_val = X_train.align(X_val, join='left', axis=1, fill_value=-1)
    X_val = X_val.fillna(-1).astype(np.float64)

    print(f"Training Baseline Random Forest on {X_train.shape[0]} samples across {X_train.shape[1]} features...")
    print(f"Features: {list(X_train.columns)}")

    clf = RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced')
    clf.fit(X_train, y_train)

    # Validation Evaluation
    val_preds = clf.predict(X_val)
    val_probs = clf.predict_proba(X_val)[:, 1] if hasattr(clf, "predict_proba") else val_preds

    print("\n--- Validation Performance ---")
    print(classification_report(y_val, val_preds, digits=4))
    if len(np.unique(y_val)) > 1:
        print(f"ROC-AUC Score: {roc_auc_score(y_val, val_probs):.4f}")

    # Save model artifact
    os.makedirs(model_dir, exist_ok=True)
    model_path = os.path.join(model_dir, "baseline_model.pkl")
    joblib.dump({"model": clf, "feature_cols": list(X_train.columns)}, model_path)
    print(f"\nModel saved successfully to {model_path}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", required=True)
    parser.add_argument("--val", required=True)
    parser.add_argument("--model_dir", required=True)
    args = parser.parse_args()
    train(args.train, args.val, args.model_dir)
