import os
import argparse
import joblib
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import confusion_matrix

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

def generate_report_figures(model_path, test_path, output_dir):
    os.makedirs(output_dir, exist_ok=True)
    
    # 1. Load Model Artifact
    print(f"Loading model from {model_path}...")
    artifact = joblib.load(model_path)
    clf = artifact["model"]
    feature_cols = artifact["feature_cols"]

    # 2. Plot Feature Importances
    print("Generating Feature Importance plot...")
    importances = pd.Series(clf.feature_importances_, index=feature_cols).sort_values(ascending=True)
    
    plt.figure(figsize=(10, 6))
    sns.set_theme(style="whitegrid")
    ax = importances.plot(kind='barh', color='#1f77b4')
    plt.title("Random Forest Baseline - Feature Importances", fontsize=14, fontweight='bold')
    plt.xlabel("Gini Importance Score", fontsize=12)
    plt.ylabel("Telemetry Feature", fontsize=12)
    plt.tight_layout()
    
    fig_importance_path = os.path.join(output_dir, "feature_importance.png")
    plt.savefig(fig_importance_path, dpi=300)
    plt.close()
    print(f"Saved: {fig_importance_path}")

    # 3. Plot Confusion Matrix
    print(f"Loading test set from {test_path}...")
    test_df = pd.read_parquet(test_path)
    y_test = test_df['label'].values
    X_test = preprocess_features(test_df, feature_cols)
    test_preds = clf.predict(X_test)

    cm = confusion_matrix(y_test, test_preds)
    
    plt.figure(figsize=(7, 6))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', cbar=False,
                xticklabels=['Benign (0)', 'Malicious (1)'],
                yticklabels=['Benign (0)', 'Malicious (1)'],
                annot_kws={"size": 14, "weight": "bold"})
    plt.title("Test Set Confusion Matrix", fontsize=14, fontweight='bold')
    plt.xlabel("Predicted Label", fontsize=12)
    plt.ylabel("Actual Ground Truth", fontsize=12)
    plt.tight_layout()

    fig_cm_path = os.path.join(output_dir, "confusion_matrix.png")
    plt.savefig(fig_cm_path, dpi=300)
    plt.close()
    print(f"Saved: {fig_cm_path}")

    # 4. Plot Detection Rate by Attack Type
    if 'attack_type' in test_df.columns:
        print("Generating Detection Rate by Attack Type plot...")
        test_df['pred'] = test_preds
        attacks = test_df[test_df['label'] == 1]
        
        rates = []
        for atk, group in attacks.groupby('attack_type'):
            detected = (group['pred'] == 1).sum()
            total = len(group)
            rates.append({'Attack Type': atk.upper(), 'Detection Rate (%)': (detected / total) * 100})
            
        rates_df = pd.DataFrame(rates)
        
        plt.figure(figsize=(8, 5))
        sns.barplot(data=rates_df, x='Attack Type', y='Detection Rate (%)', palette='crest')
        plt.title("Detection Recall by Active Directory Attack Technique", fontsize=14, fontweight='bold')
        plt.ylim(0, 105)
        plt.ylabel("Recall Percentage (%)", fontsize=12)
        plt.xlabel("Attack Technique", fontsize=12)
        for index, row in rates_df.iterrows():
            plt.text(index, row['Detection Rate (%)'] + 2, f"{row['Detection Rate (%)']:.1f}%", ha='center', fontweight='bold')
        plt.tight_layout()

        fig_attack_path = os.path.join(output_dir, "attack_detection_rate.png")
        plt.savefig(fig_attack_path, dpi=300)
        plt.close()
        print(f"Saved: {fig_attack_path}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--test", required=True)
    parser.add_argument("--out_dir", default=r".\reports\figures")
    args = parser.parse_args()
    generate_report_figures(args.model, args.test, args.out_dir)
