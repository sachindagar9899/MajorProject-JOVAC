from core.ml_engine import train_and_save
if __name__=="__main__":
    info=train_and_save()
    print("Training complete:", info)
