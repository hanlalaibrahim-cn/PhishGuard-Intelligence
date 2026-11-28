import argparse
from pathlib import Path
from phishguard.dataset.pipeline import generate_dataset

def main():
 p=argparse.ArgumentParser(description='Generate a URL-feature dataset from local CSV sources')
 p.add_argument('--benign',type=Path,required=True); p.add_argument('--phishing',type=Path,required=True)
 p.add_argument('--output',type=Path,required=True); p.add_argument('--url-column')
 a=p.parse_args(); print(generate_dataset([('benign',a.benign),('phishing',a.phishing)],a.output,a.url_column))
if __name__=='__main__': main()
