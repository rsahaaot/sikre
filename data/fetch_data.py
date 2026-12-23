"""Download the open corpus used by the trace experiments."""
import os
import urllib.request

URL = ("https://huggingface.co/api/datasets/spawn99/CornellMovieDialogCorpus"
       "/parquet/default/movie_lines/0.parquet")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "movie_lines.parquet")

if __name__ == "__main__":
    if os.path.exists(OUT):
        print("already present:", OUT)
    else:
        print("downloading Cornell Movie-Dialogs Corpus ...")
        urllib.request.urlretrieve(URL, OUT)
        print("wrote", OUT, os.path.getsize(OUT), "bytes")
