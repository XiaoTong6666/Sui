PACKAGES="/data/adb/sui/packages"
if [ -r "$PACKAGES" ]; then
  {
    IFS= read -r _version
    IFS= read -r _tag
    IFS= read -r SYSTEMUI_PACKAGE
  } < "$PACKAGES"
else
  SYSTEMUI_PACKAGE=
fi
if [ -z "$SYSTEMUI_PACKAGE" ]; then
  log -t Sui "[Action] SystemUI package metadata is missing"
  exit 1
fi

API=$(getprop ro.build.version.sdk)
if [ "$API" -ge 29 ]; then
  am broadcast -a android.telephony.action.SECRET_CODE -d android_secret_code://784784 "$SYSTEMUI_PACKAGE"
else
  am broadcast -a android.provider.Telephony.SECRET_CODE -d android_secret_code://784784 "$SYSTEMUI_PACKAGE"
fi
