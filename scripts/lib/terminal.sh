#!/usr/bin/env bash
language_file=/etc/monitorctl.lang

set_language() {
  local configured=
  if [[ -r $language_file ]]; then read -r configured < "$language_file" || true; fi
  local chosen=${1:-${MONITORCTL_LANG:-$configured}}
  case "${chosen:-${LC_ALL:-${LC_MESSAGES:-${LANG:-en}}}}" in
    zh*) language=zh ;;
    *) language=en ;;
  esac
}
valid_language() { [[ $1 == en || $1 == zh ]]; }
tr_text() {
  if [[ $language == zh ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi
}
heading() {
  local label
  label=$(tr_text "$1" "$2")
  if [[ -t 1 && ${TERM:-dumb} != dumb && ! ${NO_COLOR+x} ]]; then
    printf '\n\033[1;36m%s\033[0m\n' "$label"
  else
    printf '\n%s\n' "$label"
  fi
}
entry() { printf '  %s  %s\n' "$1" "$(tr_text "$2" "$3")"; }
prompt() {
  local variable=$1
  shift
  read -r -p "$(tr_text "$1" "$2")" "$variable" </dev/tty
}
ask_yes() {
  local answer
  prompt answer "$1 [y/N] " "$2 [y/N] " || return 1
  [[ $answer == [Yy] || $answer == yes ]]
}
save_language() {
  local temp
  temp=$(mktemp /etc/.monitorctl.lang.XXXXXXXX)
  printf '%s\n' "$language" > "$temp"
  chmod 0644 "$temp"
  mv -fT -- "$temp" "$language_file"
}
