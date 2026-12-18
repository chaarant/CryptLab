from flask import Flask, render_template, request
import os
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.caesar import (
    encrypt as caesar_encrypt,
    brute_force,
    predict_key
)

from crypto.rsa import (
    generate_keys,
    encrypt_number,
    decrypt_number
)

from crypto.aes import (
    encrypt as aes_encrypt,
    decrypt as aes_decrypt
)

from crypto.analysis import run_analysis


app = Flask(__name__)


# =========================================================
# HOME
# =========================================================

@app.route("/")
def home():
    return render_template("index.html")


# =========================================================
# CAESAR CIPHER
# =========================================================

@app.route("/encrypt", methods=["POST"])
def encrypt_caesar():
    try:
        message = request.form["message"]
        shift = int(request.form["shift"])

        encrypted = caesar_encrypt(
            message,
            shift
        )

        attack_results = brute_force(
            encrypted
        )

        prediction = predict_key(
            attack_results
        )

        predicted_key = prediction["key"]
        predicted_message = prediction["message"]

        prediction_correct = (
            predicted_key == shift
        )

        return render_template(
            "index.html",

            original=message,
            shift=shift,
            encrypted=encrypted,

            attack_results=attack_results,

            predicted_key=predicted_key,
            predicted_message=predicted_message,

            prediction_correct=prediction_correct
        )

    except Exception as error:
        return render_template(
            "index.html",
            caesar_error=str(error)
        )


# =========================================================
# RSA
# =========================================================

@app.route("/rsa", methods=["POST"])
def rsa():
    try:
        p = int(request.form["p"])
        q = int(request.form["q"])

        message = int(
            request.form["rsa_message"]
        )

        keys = generate_keys(
            p,
            q
        )

        ciphertext = encrypt_number(
            message,
            keys["e"],
            keys["n"]
        )

        decrypted = decrypt_number(
            ciphertext,
            keys["d"],
            keys["n"]
        )

        return render_template(
            "index.html",

            rsa_result=True,

            rsa_p=p,
            rsa_q=q,
            rsa_message=message,

            rsa_n=keys["n"],
            rsa_phi=keys["phi"],
            rsa_e=keys["e"],
            rsa_d=keys["d"],

            rsa_ciphertext=ciphertext,
            rsa_decrypted=decrypted
        )

    except Exception as error:
        return render_template(
            "index.html",
            rsa_error=str(error)
        )


# =========================================================
# AES-256-GCM
# =========================================================

@app.route("/aes", methods=["POST"])
def aes():
    try:
        message = request.form[
            "aes_message"
        ]

        result = aes_encrypt(
            message
        )

        decrypted = aes_decrypt(
            result["key"],
            result["nonce"],
            result["encrypted_data"]
        )

        return render_template(
            "index.html",

            aes_result=True,
            aes_message=message,

            aes_key=result["key"].hex(),
            aes_nonce=result["nonce"].hex(),

            aes_ciphertext=
                result["ciphertext"].hex(),

            aes_tag=
                result["tag"].hex(),

            aes_decrypted=decrypted
        )

    except Exception as error:
        return render_template(
            "index.html",
            aes_error=str(error)
        )


# =========================================================
# SECURITY ANALYSIS
# =========================================================

@app.route("/analysis", methods=["POST"])
def analysis():
    try:
        message = request.form[
            "analysis_message"
        ]

        result = run_analysis(
            message
        )

        return render_template(
            "index.html",

            analysis_result=True,
            analysis_message=message,

            original_analysis_ciphertext=
                result["original_ciphertext"],

            modified_analysis_ciphertext=
                result["modified_ciphertext"],

            changed_bits=
                result["changed_bits"],

            total_bits=
                result["total_bits"],

            avalanche_percentage=
                result["percentage"],

            plaintext_entropy=
                result["plaintext_entropy"],

            ciphertext_entropy=
                result["ciphertext_entropy"]
        )

    except Exception as error:
        return render_template(
            "index.html",
            analysis_error=str(error)
        )


# =========================================================
# PERFORMANCE BENCHMARK
# =========================================================

def run_benchmark():
    iterations = 5000

    test_message = (
        "CryptLab performance benchmark message "
        "for cryptographic algorithm analysis."
    )

    # Caesar
    start = time.perf_counter()

    for _ in range(iterations):
        caesar_encrypt(
            test_message,
            7
        )

    caesar_total = (
        time.perf_counter() - start
    )

    caesar_average = (
        caesar_total / iterations
    ) * 1_000_000


    # AES-256-GCM
    aes_key = AESGCM.generate_key(
        bit_length=256
    )

    aes_cipher = AESGCM(
        aes_key
    )

    message_bytes = test_message.encode(
        "utf-8"
    )

    start = time.perf_counter()

    for _ in range(iterations):

        nonce = os.urandom(12)

        aes_cipher.encrypt(
            nonce,
            message_bytes,
            None
        )

    aes_total = (
        time.perf_counter() - start
    )

    aes_average = (
        aes_total / iterations
    ) * 1_000_000


    # Educational RSA
    rsa_keys = generate_keys(
        61,
        53
    )

    rsa_message = 42

    start = time.perf_counter()

    for _ in range(iterations):

        encrypt_number(
            rsa_message,
            rsa_keys["e"],
            rsa_keys["n"]
        )

    rsa_total = (
        time.perf_counter() - start
    )

    rsa_average = (
        rsa_total / iterations
    ) * 1_000_000


    return {
        "iterations": iterations,

        "message_length":
            len(message_bytes),

        "caesar_total":
            caesar_total * 1000,

        "caesar_average":
            caesar_average,

        "aes_total":
            aes_total * 1000,

        "aes_average":
            aes_average,

        "rsa_total":
            rsa_total * 1000,

        "rsa_average":
            rsa_average
    }


@app.route("/benchmark", methods=["POST"])
def benchmark():
    try:
        results = run_benchmark()

        return render_template(
            "index.html",

            benchmark_result=True,

            benchmark_iterations=
                results["iterations"],

            benchmark_message_length=
                results["message_length"],

            caesar_total=
                results["caesar_total"],

            caesar_average=
                results["caesar_average"],

            aes_total=
                results["aes_total"],

            aes_average=
                results["aes_average"],

            rsa_total=
                results["rsa_total"],

            rsa_average=
                results["rsa_average"]
        )

    except Exception as error:
        return render_template(
            "index.html",
            benchmark_error=str(error)
        )


# =========================================================
# START APP
# =========================================================

if __name__ == "__main__":
    app.run(debug=True)