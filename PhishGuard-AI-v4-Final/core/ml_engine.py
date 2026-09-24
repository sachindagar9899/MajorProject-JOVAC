import os, joblib, numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from .features import extract_features, FEATURE_NAMES
BASE=os.path.dirname(os.path.dirname(__file__))
MODEL=os.path.join(BASE,"models","phishing_model.joblib")
META=os.path.join(BASE,"models","metrics.json")

def _synthetic_training():
    # Reproducible fallback so the project can run without bundling a third-party dataset.
    rng=np.random.default_rng(42); X=[]; y=[]
    for label in [0,1]:
        for _ in range(1200):
            if label==0:
                row=[rng.normal(35,12),rng.normal(15,5),rng.integers(1,4),rng.integers(0,2),rng.integers(0,3),rng.integers(0,2),1,rng.integers(0,1),0,rng.integers(0,2),rng.integers(1,15),rng.integers(0,10)]
            else:
                row=[rng.normal(100,35),rng.normal(35,12),rng.integers(2,7),rng.integers(1,6),rng.integers(1,10),rng.integers(1,5),rng.integers(0,2),rng.integers(0,2),rng.integers(0,2),rng.integers(2,8),rng.integers(5,80),rng.integers(0,60)]
            X.append(row);y.append(label)
    return np.asarray(X),np.asarray(y)

def train_and_save():
    os.makedirs(os.path.dirname(MODEL),exist_ok=True)
    X,y=_synthetic_training()
    Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
    model=GradientBoostingClassifier(random_state=42)
    model.fit(Xtr,ytr); pred=model.predict(Xte)
    metrics={"accuracy":float(accuracy_score(yte,pred)),"precision":float(precision_score(yte,pred)),"recall":float(recall_score(yte,pred)),"f1":float(f1_score(yte,pred)),"dataset_note":"Synthetic fallback training data. Replace with a validated phishing dataset for research-grade metrics."}
    joblib.dump({"model":model,"feature_names":FEATURE_NAMES},MODEL)
    import json
    with open(META,"w") as f: json.dump(metrics,f,indent=2)
    return metrics

def load_model():
    if not os.path.exists(MODEL): train_and_save()
    return joblib.load(MODEL)

def predict_url(url):
    d=load_model(); proba=d["model"].predict_proba(extract_features(url))[0]
    label=int(np.argmax(proba))
    return {"label":"PHISHING" if label==1 else "LEGITIMATE","confidence":float(proba[label]*100),"model":"GradientBoostingClassifier","phishing_probability":float(proba[1]*100)}

def model_status():
    return "trained model loaded" if os.path.exists(MODEL) else "model will train automatically"
