#!/bin/sh
set -eu

# Run after extracting the patch. The administrator script now belongs to its template.
cd -- "$(dirname -- "$0")"
FILE="assets/keyharbor/keyharboradmin.js"

if [ ! -e "$FILE" ] && [ ! -L "$FILE" ]; then
	echo "Legacy administrator script is already absent."
	exit 0
fi

if [ ! -f "$FILE" ] || [ -L "$FILE" ]; then
	echo "Refusing to remove unexpected file type: $FILE" >&2
	exit 1
fi

ACTUAL=$(sha256sum "$FILE" | cut -d ' ' -f 1)
case "$ACTUAL" in
	d6f1738322f732ac99b6115fb1359c2df867dd3bfc6709e990a9e226d5436de4|57bd09015904331513c88b001b92aa6bb81c696cc8c85d37f58c3301018d36f7|20b65ae5c721ba9839082e9510c80f2a01c824f5eeccd83418f8267f33d9ef15)
		rm -- "$FILE"
		echo "Removed legacy administrator script."
		;;
	*)
		echo "Refusing to remove modified legacy administrator script: $FILE" >&2
		exit 1
		;;
esac
