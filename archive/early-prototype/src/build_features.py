import sys
import os
import pandas as pd
import numpy as np

def generate_window_features(df):
    print("Generating rolling time-window aggregation features...")
    df = df.copy()
    
    # Ensure datetime format for rolling windows
    if 'timestamp' in df.columns:
        df['dt'] = pd.to_datetime(df['timestamp'], errors='coerce')
    else:
        df['dt'] = pd.Timestamp.now()
        
    df = df.sort_values('dt').reset_index(drop=True)
    
    # Feature 1: Rolling event counts per host over 60s and 300s windows
    df['events_host_60s'] = df.groupby('host')['dt'].transform(lambda x: df.loc[x.index].set_index('dt')['event_id'].rolling('60s').count().values)
    df['events_host_300s'] = df.groupby('host')['dt'].transform(lambda x: df.loc[x.index].set_index('dt')['event_id'].rolling('300s').count().values)
    
    # Feature 2: Rolling unique accounts targeted per source IP (encoding strings to numeric category codes first)
    if 'src_ip' in df.columns and 'account' in df.columns:
        df['account_code'] = df['account'].astype('category').cat.codes
        df['unique_accounts_src_60s'] = df.groupby('src_ip')['dt'].transform(
            lambda x: df.loc[x.index].set_index('dt')['account_code'].rolling('60s').apply(lambda y: len(np.unique(y)), raw=True).values
        )
        df = df.drop(columns=['account_code'])
    else:
        df['unique_accounts_src_60s'] = 1.0

    # Feature 3: High-Risk Event ID Flags
    high_risk_ids = [1, 3, 10, 4624, 4625, 4768, 4769]
    df['is_high_risk_event'] = df['event_id'].apply(lambda x: 1.0 if x in high_risk_ids else 0.0)
    
    df = df.drop(columns=['dt'], errors='ignore')
    return df

def process_splits():
    processed_dir = r".\data\processed"
    for split in ['train.parquet', 'val.parquet', 'test.parquet']:
        path = os.path.join(processed_dir, split)
        if os.path.exists(path):
            print(f"Processing {split}...")
            df = pd.read_parquet(path)
            enhanced_df = generate_window_features(df)
            out_path = os.path.join(processed_dir, f"enhanced_{split}")
            enhanced_df.to_parquet(out_path)
            print(f"Saved enhanced dataset to {out_path} ({enhanced_df.shape[1]} features)")

if __name__ == "__main__":
    process_splits()
