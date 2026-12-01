#!/bin/sh
# The fixture rejects every verb/option outside the intended CRI queries.
[ "$1" = --config ] && [ "$2" = /dev/null ] && [ "$3" = --runtime-endpoint ] &&
[ "$4" = "$6" ] && [ "$5" = --image-endpoint ] && [ "$7" = --timeout ] || exit 21
shift 8
id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
case "$*" in
  "pods -o json") echo '{"items":[{"id":"sandbox","metadata":{"name":"example","namespace":"ns"},"state":"SANDBOX_READY"}]}' ;;
  "images -o json") echo '{"images":[{"id":"sha256:abc","repoTags":["demo:v1"],"repoDigests":["demo@sha256:abc"]}]}' ;;
  "ps -o json -a") printf '{"containers":[{"id":"%s","podSandboxId":"sandbox","metadata":{"name":"web"},"state":"CONTAINER_RUNNING","image":{"image":"demo:v1"},"imageRef":"demo@sha256:abc"},{"id":false}]}' "$id" ;;
  "inspect -o json $id") printf '{"status":{"id":"%s"},"info":{"pid":0,"runtimeSpec":{"process":{"env":["SENTINEL_DO_NOT_REPORT"]}}}}' "$id" ;;
  *) exit 22 ;;
esac
