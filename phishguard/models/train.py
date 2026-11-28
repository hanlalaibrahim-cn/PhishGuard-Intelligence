from __future__ import annotations
import argparse, json
from pathlib import Path
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, average_precision_score, brier_score_loss, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.calibration import CalibratedClassifierCV
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier, VotingClassifier
import joblib

TARGET='label'
DROP={'url','source_file','url_sha256'}
def train(csv_path:Path, output_dir:Path):
    df=pd.read_csv(csv_path)
    if TARGET not in df: raise ValueError("Dataset must contain a 'label' column")
    df=df.drop_duplicates(); y=df[TARGET].astype(int); X=df.drop(columns=[TARGET,*[c for c in DROP if c in df]])
    if y.nunique()!=2: raise ValueError('Training requires both label classes')
    if not all(pd.api.types.is_numeric_dtype(X[c]) for c in X): raise ValueError('All feature columns must be numeric')
    X_train,X_test,y_train,y_test=train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
    candidates={'random_forest':RandomForestClassifier(n_estimators=300,class_weight='balanced',random_state=42,n_jobs=-1),
                'extra_trees':ExtraTreesClassifier(n_estimators=300,class_weight='balanced',random_state=42,n_jobs=-1),
                'hist_gradient_boosting':HistGradientBoostingClassifier(random_state=42)}
    output_dir.mkdir(parents=True,exist_ok=True); results=[]; best=None; best_score=-1
    for name,est in candidates.items():
        base=Pipeline([('imputer',SimpleImputer(strategy='median',add_indicator=True)),('model',est)])
        pipe=CalibratedClassifierCV(base, method='sigmoid', cv=3)
        pipe.fit(X_train,y_train); pred=pipe.predict(X_test)
        try: auc=roc_auc_score(y_test,pipe.predict_proba(X_test)[:,1])
        except Exception: auc=None
        metrics={'model':name,'accuracy':accuracy_score(y_test,pred),'precision':precision_score(y_test,pred,zero_division=0),
                 'recall':recall_score(y_test,pred,zero_division=0),'f1':f1_score(y_test,pred,zero_division=0),'roc_auc':auc,
                 'pr_auc':average_precision_score(y_test,pipe.predict_proba(X_test)[:,1]),
                 'brier_score':brier_score_loss(y_test,pipe.predict_proba(X_test)[:,1]),
                 'confusion_matrix':confusion_matrix(y_test,pred).tolist()}
        results.append(metrics)
        if metrics['f1']>best_score: best_score=metrics['f1']; best=(name,pipe)
    joblib.dump({'pipeline':best[1],'features':list(X.columns),'model_name':best[0],'dataset':str(csv_path)},output_dir/'phishguard_model.joblib')
    report={'split':'stratified random split; URL/domain grouping not guaranteed; calibration uses 3-fold CV within training data','test_size':.2,'random_state':42,'metrics':results,
            'selected_model':best[0],'calibration':'sigmoid calibration fitted within training folds', 'warning':'Use a time-based and domain-grouped holdout before making real-world generalization claims. Calibrated scores are not proof of real-world calibration under distribution shift.'}
    (output_dir/'benchmark.json').write_text(json.dumps(report,indent=2))
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('dataset',type=Path); p.add_argument('--output',type=Path,default=Path('artifacts/models')); a=p.parse_args(); print(json.dumps(train(a.dataset,a.output),indent=2))
