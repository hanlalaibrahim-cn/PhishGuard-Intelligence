"""Optional model inference with strict feature-schema alignment."""
from __future__ import annotations
from pathlib import Path
import joblib

MODEL_PATH=Path(__file__).resolve().parents[2]/'artifacts'/'models'/'phishguard_model.joblib'

def model_assessment(features: dict, model_path: Path = MODEL_PATH) -> dict:
    if not model_path.exists(): return {'available':False,'prediction':None,'probability':None,'model_name':None,'reason':'No trained PhishGuard model artifact is installed.'}
    try:
        artifact=joblib.load(model_path); names=artifact['features']; pipeline=artifact['pipeline']
        row=[[features.get(name,0) for name in names]]
        prediction=int(pipeline.predict(row)[0]); probability=float(pipeline.predict_proba(row)[0][1]) if hasattr(pipeline,'predict_proba') else None
        return {'available':True,'prediction':'phishing' if prediction==1 else 'benign','probability':round(probability,4) if probability is not None else None,'model_name':artifact.get('model_name','unknown'),'reason':None}
    except Exception as exc:
        return {'available':False,'prediction':None,'probability':None,'model_name':None,'reason':f'Model unavailable: {type(exc).__name__}'}
