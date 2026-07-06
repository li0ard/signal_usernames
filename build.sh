#!/bin/bash

protoc --plugin=$(npm root)/.bin/protoc-gen-ts \
    --ts_out=src/proto \
    --ts_opt=no_namespace \
    -I=src/proto \
    src/proto/*.proto