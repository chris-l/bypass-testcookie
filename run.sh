#!/bin/bash

mitmdump -k -s bypass-testcookie.py -v --mode reverse:$1
