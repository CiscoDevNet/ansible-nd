#!/bin/bash
#
# Consul KV Sync Tool for ND Nightly Pipeline
# Syncs pipeline files (Jenkinsfiles + YAML playbooks) to Consul
# Excludes documentation, markdown, and learning files
#
# Usage:
#   ./consul_sync.sh [--consul-host HOST] [--consul-port PORT] [--prefix PREFIX] [--dry-run]
#
# Examples:
#   ./consul_sync.sh --consul-host consul.example.com
#   ./consul_sync.sh --dry-run  # Show what would be synced without actual sync
#

set -euo pipefail

# Configuration
CONSUL_HOST="${CONSUL_HOST:-localhost}"
CONSUL_PORT="${CONSUL_PORT:-8500}"
CONSUL_PREFIX="${CONSUL_PREFIX:-releases/ansible-nd-pipeline-20261120}"
PIPELINE_DIR="nd_pipeline"
DRY_RUN=false
METHOD="consul"  # Default to consul CLI, fallback to curl

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --consul-host)
            CONSUL_HOST="$2"
            shift 2
            ;;
        --consul-port)
            CONSUL_PORT="$2"
            shift 2
            ;;
        --prefix)
            CONSUL_PREFIX="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --method)
            METHOD="$2"
            shift 2
            ;;
        --help)
            show_help
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            show_help
            exit 1
            ;;
    esac
done

show_help() {
    cat << 'EOF'
Consul KV Sync Tool for ND Nightly Pipeline

USAGE:
  ./consul_sync.sh [OPTIONS]

OPTIONS:
  --consul-host HOST       Consul server hostname (default: localhost)
  --consul-port PORT       Consul server port (default: 8500)
  --prefix PREFIX          Consul KV prefix (default: releases/ansible-nd-pipeline-20261120)
  --method METHOD          Sync method: consul or curl (default: consul)
  --dry-run               Show what would be synced without actual sync
  --help                  Show this help message

ENVIRONMENT VARIABLES:
  CONSUL_HOST             Override default Consul host
  CONSUL_PORT             Override default Consul port
  CONSUL_PREFIX           Override default Consul prefix

EXAMPLES:
  ./consul_sync.sh --consul-host consul.example.com
  ./consul_sync.sh --dry-run
  ./consul_sync.sh --method curl

REQUIREMENTS:
  - For 'consul' method: consul CLI installed
  - For 'curl' method: curl installed
  - Files to sync: Jenkinsfiles and YAML playbooks in nd_pipeline/

EXCLUDED:
  - Documentation files (*.md, *.txt)
  - Directories: docs/, docs_backup/, learning/, knowledge/
  - Git metadata (.git/)
  - System files (.DS_Store)

EOF
}

log_info() {
    echo -e "${BLUE}[INFO]${NC} $*"
}

log_success() {
    echo -e "${GREEN}[✓]${NC} $*"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $*"
}

log_warning() {
    echo -e "${YELLOW}[WARN]${NC} $*"
}

check_method() {
    if command -v consul &> /dev/null; then
        METHOD="consul"
        log_info "Using 'consul' CLI method"
        return 0
    elif command -v curl &> /dev/null; then
        METHOD="curl"
        log_warning "consul CLI not found, falling back to curl method"
        return 0
    else
        log_error "Neither 'consul' CLI nor 'curl' found"
        log_error "Install one of them to proceed:"
        log_error "  macOS: brew install consul  OR  brew install curl"
        log_error "  Linux: apt-get install consul  OR  apt-get install curl"
        return 1
    fi
}

find_files_to_sync() {
    find "$PIPELINE_DIR" -type f \
        \( -name 'Jenkinsfile*' -o -name '*.yaml' -o -name '*.yml' \) \
        ! -path '*/.git/*' \
        ! -path '*/docs*' \
        ! -path '*learning*' \
        ! -path '*knowledge*' \
        ! -name '*.md' \
        ! -name '*.txt' \
        2>/dev/null | sort
}

sync_file_consul() {
    local filepath="$1"
    local rel_path="${filepath#$PIPELINE_DIR/}"
    local consul_key="${CONSUL_PREFIX}/${rel_path}"
    
    if [[ "$DRY_RUN" == true ]]; then
        echo "  [DRY-RUN] Would sync: $rel_path"
        return 0
    fi
    
    if consul kv put "$consul_key" @"$filepath" > /dev/null 2>&1; then
        log_success "$rel_path"
        return 0
    else
        log_error "$rel_path - Failed to sync"
        return 1
    fi
}

sync_file_curl() {
    local filepath="$1"
    local rel_path="${filepath#$PIPELINE_DIR/}"
    local consul_key="${CONSUL_PREFIX}/${rel_path}"
    local consul_url="http://${CONSUL_HOST}:${CONSUL_PORT}/v1/kv/${consul_key}"
    
    if [[ "$DRY_RUN" == true ]]; then
        echo "  [DRY-RUN] Would sync: $rel_path → $consul_url"
        return 0
    fi
    
    local response
    response=$(curl -s -X PUT --data-binary @"$filepath" "$consul_url" 2>&1)
    
    if [[ $? -eq 0 ]] && [[ "$response" == "true" ]]; then
        log_success "$rel_path"
        return 0
    else
        log_error "$rel_path - HTTP response: $response"
        return 1
    fi
}

main() {
    echo ""
    echo "╔════════════════════════════════════════════════════════════════╗"
    echo "║   Consul KV Sync Tool - ND Nightly Pipeline                   ║"
    echo "╚════════════════════════════════════════════════════════════════╝"
    echo ""
    
    # Check if pipeline directory exists
    if [[ ! -d "$PIPELINE_DIR" ]]; then
        log_error "Pipeline directory not found: $PIPELINE_DIR"
        exit 1
    fi
    
    # Determine sync method
    if ! check_method; then
        exit 1
    fi
    
    # Display configuration
    log_info "Configuration:"
    echo "  Consul Host:  $CONSUL_HOST"
    echo "  Consul Port:  $CONSUL_PORT"
    echo "  Consul Prefix: $CONSUL_PREFIX"
    echo "  Sync Method:  $METHOD"
    echo "  Dry Run:      $DRY_RUN"
    echo ""
    
    # Find files to sync
    log_info "Scanning for files to sync..."
    files_to_sync=($(find_files_to_sync))
    file_count=${#files_to_sync[@]}
    
    if [[ $file_count -eq 0 ]]; then
        log_error "No files found to sync"
        exit 1
    fi
    
    log_info "Found $file_count files to sync"
    echo ""
    
    # Display file breakdown
    jenkinsfile_count=$(printf '%s\n' "${files_to_sync[@]}" | grep -c "Jenkinsfile" || true)
    yaml_count=$(printf '%s\n' "${files_to_sync[@]}" | grep -c "\.ya\?ml" || true)
    
    log_info "File breakdown:"
    echo "  Jenkinsfiles: $jenkinsfile_count"
    echo "  YAML files:   $yaml_count"
    echo ""
    
    # Confirm before syncing (unless dry-run)
    if [[ "$DRY_RUN" == false ]]; then
        read -p "Proceed with syncing $file_count files? (yes/no) " -r
        if [[ ! $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
            log_warning "Sync cancelled by user"
            exit 0
        fi
        echo ""
    fi
    
    # Sync files
    log_info "Starting sync..."
    echo ""
    
    synced=0
    failed=0
    
    for filepath in "${files_to_sync[@]}"; do
        if [[ "$METHOD" == "consul" ]]; then
            if sync_file_consul "$filepath"; then
                ((synced++))
            else
                ((failed++))
            fi
        else
            if sync_file_curl "$filepath"; then
                ((synced++))
            else
                ((failed++))
            fi
        fi
    done
    
    # Summary
    echo ""
    echo "╔════════════════════════════════════════════════════════════════╗"
    echo "║                       SYNC COMPLETE                            ║"
    echo "╚════════════════════════════════════════════════════════════════╝"
    echo ""
    log_info "Results:"
    echo "  Total Files:  $file_count"
    log_success "Synced: $synced"
    if [[ $failed -gt 0 ]]; then
        log_error "Failed: $failed"
    fi
    echo ""
    
    if [[ "$DRY_RUN" == true ]]; then
        log_warning "This was a dry-run. No files were actually synced."
        echo ""
    fi
    
    # Exit status
    if [[ $failed -gt 0 ]] && [[ "$DRY_RUN" == false ]]; then
        log_error "Sync completed with errors"
        exit 1
    else
        if [[ "$DRY_RUN" == false ]]; then
            log_success "All files synced successfully!"
        fi
        exit 0
    fi
}

main "$@"
