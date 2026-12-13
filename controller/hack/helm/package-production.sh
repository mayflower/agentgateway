#!/usr/bin/env bash
# Package the production charts without changing upstream chart defaults.
set -euo pipefail

cd "$(dirname "$0")/../.."
out=${1:?expected an absolute output directory}
tag="production-${GITHUB_SHA:?}"
registry=${REGISTRY:?}
version=${VERSION:?}
helm=${HELM:-"$PWD/../tools/helm"}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

for chart in agentgateway agentgateway-standalone; do
  cp -R "install/helm/$chart" "$stage/$chart"
  # Set the shared image defaults, preserving controller and proxy overrides.
  sed -i -e "s|^  registry: cr.agentgateway.dev$|  registry: $registry|" \
         -e "s|^  tag: \"\"$|  tag: \"$tag\"|" "$stage/$chart/values.yaml"
done

# Use the release target's compact CRDs to stay within the Helm Secret size limit.
make package-agentgateway-charts '.SHELLFLAGS=-ec' HELM="$helm" TEST_ASSET_DIR="$out" \
  HELM_CHART_DIR_AGW="$stage/agentgateway" \
  HELM_CHART_DIR_AGW_STANDALONE="$stage/agentgateway-standalone" \
  HELM_PACKAGE_ARGS="--version $version --app-version $tag"

for chart in agentgateway agentgateway-crds agentgateway-standalone; do
  "$helm" lint "$out/$chart-$version.tgz"
  "$helm" template production "$out/$chart-$version.tgz" > "$stage/$chart.yaml"
done
grep -Fq "image: \"$registry/controller:$tag\"" "$stage/agentgateway.yaml"
grep -A1 'name: AGW_PROXY_IMAGE_REGISTRY' "$stage/agentgateway.yaml" | grep -Fq "value: $registry"
grep -A1 'name: AGW_PROXY_IMAGE_TAG' "$stage/agentgateway.yaml" | grep -Fq "value: \"$tag\""
grep -Fq "image: \"$registry/agentgateway:$tag\"" "$stage/agentgateway-standalone.yaml"
grep -Fq '"requireDpop"' "$stage/agentgateway-crds.yaml"
