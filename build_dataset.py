"""build_dataset.py - downloads sample emails and fills dataset/legit and dataset/phishing."""
import io
import os
import random
import tarfile
import urllib.request
import zipfile

PHISHING_URL = "https://github.com/rf-peixoto/phishing_pot/archive/refs/heads/main.zip"
LEGIT_URL = "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2"
COUNT = 30  # emails per class
random.seed(42)


def download(url):
    print("downloading", url)
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


def save(folder, prefix, index, data):
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, f"{prefix}{index:02d}.eml"), "wb") as f:
        f.write(data)


def build_phishing():
    zf = zipfile.ZipFile(io.BytesIO(download(PHISHING_URL)))
    names = [n for n in zf.namelist() if n.lower().endswith(".eml")]
    for i, name in enumerate(random.sample(names, min(COUNT, len(names))), 1):
        save("dataset/phishing", "pp_", i, zf.read(name))
    print("phishing saved")


def build_legit():
    tf = tarfile.open(fileobj=io.BytesIO(download(LEGIT_URL)), mode="r:bz2")
    members = [m for m in tf.getmembers()
               if m.isfile() and not os.path.basename(m.name).startswith("cmds")]
    for i, m in enumerate(random.sample(members, min(COUNT, len(members))), 1):
        save("dataset/legit", "ham_", i, tf.extractfile(m).read())
    print("legit saved")


if __name__ == "__main__":
    build_phishing()
    build_legit()