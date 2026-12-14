OUTPUT_FILE = "wordlist.txt"
PREFIX = "Acme"
DIGITS = 6


def generate_wordlist(filename: str, prefix: str, digits: int) -> None:
    total = 10**digits
    with open(filename, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(f"{prefix}{i:0{digits}d}\n" for i in range(total))


if __name__ == "__main__":
    generate_wordlist(OUTPUT_FILE, PREFIX, DIGITS)
    print(f"Generato '{OUTPUT_FILE}' con {10**DIGITS} password.")