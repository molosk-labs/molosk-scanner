import json
import sys

from stats import average, largest


def main(path):
    with open(path, encoding="utf-8") as file:
        values = json.load(file)
    return {"average": average(values), "largest": largest(values)}


if __name__ == "__main__":
    sys.stdout.write(json.dumps(main(sys.argv[1])))
