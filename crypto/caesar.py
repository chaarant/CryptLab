def encrypt(message, shift):
    result = ""

    for character in message:
        if character.isalpha():
            base = ord("A") if character.isupper() else ord("a")

            result += chr(
                (ord(character) - base + shift) % 26 + base
            )
        else:
            result += character

    return result


def decrypt(message, shift):
    return encrypt(message, -shift)


def english_score(message):
    common_words = {
        "the", "be", "to", "of", "and", "a",
        "in", "that", "have", "i", "it", "for",
        "not", "on", "with", "he", "as", "you",
        "do", "at", "this", "but", "his", "by",
        "from", "they", "we", "say", "her",
        "she", "or", "an", "will", "my", "one",
        "all", "would", "there", "their", "what",
        "so", "up", "out", "if", "about", "who",
        "get", "which", "go", "me", "when",
        "make", "can", "like", "time", "no",
        "just", "him", "know", "take", "people",
        "into", "year", "your", "good", "some",
        "could", "them", "see", "other", "than",
        "then", "now", "look", "only", "come",
        "its", "over", "think", "also", "back",
        "after", "use", "two", "how", "our",
        "work", "first", "well", "way", "even",
        "new", "want", "because", "these",
        "give", "day", "most", "us"
    }

    words = message.lower().split()
    score = 0

    for word in words:
        cleaned_word = word.strip(".,!?;:'\"()")

        if cleaned_word in common_words:
            score += 1

    return score


def brute_force(encrypted_message):
    results = []

    for key in range(1, 26):
        possible_message = decrypt(
            encrypted_message,
            key
        )

        results.append({
            "key": key,
            "message": possible_message,
            "score": english_score(possible_message)
        })

    return results


def predict_key(results):
    return max(
        results,
        key=lambda result: result["score"]
    )