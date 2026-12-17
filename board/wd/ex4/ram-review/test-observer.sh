#!/bin/bash
set -eu
cd "$(dirname "$(realpath "$0")")"
sed '/^#include/d' ex4-observe.c > work/observer.inc
gcc -O2 -Wall -Werror -Iwork mock.c -o work/mock
work/mock
