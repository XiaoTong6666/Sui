/*
 * This file is part of Sui.
 *
 * Sui is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Sui is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Sui.  If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2021-2026 Sui Contributors
 */
package rikka.sui.management

import android.content.Context
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import androidx.core.content.edit
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import rikka.sui.model.AppInfo
import rikka.sui.util.AppInfoComparator
import rikka.sui.util.BridgeServiceClient
import rikka.sui.util.Log
import rikka.sui.util.UiDebugMode
import rikka.sui.util.UiStyleSettings

class ManagementViewModel : ViewModel() {

    private val uiDebugMode = UiDebugMode.ENABLED
    val isUiDebugMode get() = uiDebugMode
    private val previewPrefs = "sui_debug_preview"
    private var previewSettings: SharedPreferences? = null
    private val fullList = ArrayList<AppInfo>()
    var showOnlyShizukuApps = false
    var isMonetEnabled = false
    var isLegacyShizukuBinderCompatEnabled = false
    var isKsuNoEscapeEnabled = false
    val adbRootState get() = AdbRootController.state
    val isAdbRootEnabled: Boolean?
        get() = adbRootState.value?.confirmedEnabled
    val isAdbRootZnInjectionEnabled: Boolean
        get() = adbRootState.value?.znInjectionEnabled ?: false
    val isAdbRootBusy: Boolean
        get() = adbRootState.value?.busy == true
    private var hasLoadedGlobalSettings = false
    val appList = MutableLiveData<Resource<List<AppInfo>?>?>(null)
    private var currentQuery: String? = null
    private var reloadJob: Job? = null

    private fun buildDisplayList(): List<AppInfo> {
        var tempSequence = fullList.asSequence()
        val query = currentQuery
        if (!query.isNullOrBlank()) {
            tempSequence = tempSequence.filter { appInfo ->
                val appName = appInfo.label ?: ""
                val packageName = appInfo.packageInfo.packageName
                appName.contains(query, ignoreCase = true) || packageName.contains(query, ignoreCase = true)
            }
        }
        return tempSequence.sortedWith(AppInfoComparator()).toList()
    }

    private fun displayList() {
        appList.postValue(Resource.success(buildDisplayList()))
    }

    fun filter(query: String?) {
        currentQuery = query
        viewModelScope.launch(Dispatchers.IO) {
            displayList()
        }
    }
    fun toggleShizukuFilter(enable: Boolean, context: Context, onResult: (Boolean) -> Unit) {
        if (showOnlyShizukuApps == enable) {
            onResult(true)
            return
        }

        if (uiDebugMode) {
            showOnlyShizukuApps = enable
            context.getSharedPreferences(previewPrefs, Context.MODE_PRIVATE).edit {
                putBoolean("show_only_shizuku", enable)
            }
            displayList()
            onResult(true)
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            val mask = BridgeServiceClient.FLAG_SHOW_ONLY_SHIZUKU_APPS
            val success = BridgeServiceClient.updateGlobalSettings(mask, if (enable) mask else 0)

            withContext(Dispatchers.Main) {
                if (success) {
                    showOnlyShizukuApps = enable
                    reload(context)
                }
                onResult(success)
            }
        }
    }

    fun toggleMonetSetting(context: Context, onResult: (Boolean) -> Unit) {
        val newState = !isMonetEnabled

        if (uiDebugMode) {
            isMonetEnabled = newState
            UiStyleSettings.setMonetEnabled(context, newState)
            onResult(true)
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            val mask = BridgeServiceClient.FLAG_MONET_DISABLED
            val success = BridgeServiceClient.updateGlobalSettings(mask, if (newState) 0 else mask)

            withContext(Dispatchers.Main) {
                if (success) {
                    isMonetEnabled = newState
                    UiStyleSettings.setMonetEnabled(context, newState)
                }
                onResult(success)
            }
        }
    }

    fun saveUiAppearance(context: Context, style: String, materialDynamicColor: Boolean, onResult: (Boolean) -> Unit) {
        if (uiDebugMode) {
            onResult(true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val success = UiStyleSettings.updateServer(style, materialDynamicColor)
            withContext(Dispatchers.Main) {
                onResult(success)
            }
        }
    }

    fun toggleLegacyShizukuBinderCompat(onResult: (Boolean) -> Unit) {
        val newState = !isLegacyShizukuBinderCompatEnabled
        if (uiDebugMode) {
            isLegacyShizukuBinderCompatEnabled = newState
            previewSettings?.edit { putBoolean("legacy_compat", newState) }
            onResult(true)
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            val mask = BridgeServiceClient.FLAG_LEGACY_SHIZUKU_BINDER_COMPAT
            val success = BridgeServiceClient.updateGlobalSettings(mask, if (newState) mask else 0)

            withContext(Dispatchers.Main) {
                if (success) {
                    isLegacyShizukuBinderCompatEnabled = newState
                }
                onResult(success)
            }
        }
    }

    fun toggleKsuNoEscape(onResult: (Boolean) -> Unit) {
        val newState = !isKsuNoEscapeEnabled
        if (uiDebugMode) {
            isKsuNoEscapeEnabled = newState
            previewSettings?.edit { putBoolean("ksu_no_escape", newState) }
            onResult(true)
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            val mask = BridgeServiceClient.FLAG_KSU_NO_ESCAPE
            val success = BridgeServiceClient.updateGlobalSettings(mask, if (newState) mask else 0)

            withContext(Dispatchers.Main) {
                if (success) {
                    isKsuNoEscapeEnabled = newState
                }
                onResult(success)
            }
        }
    }

    fun setAdbRootEnabled(enabled: Boolean) {
        if (uiDebugMode) {
            previewSettings?.edit {
                putInt("adb_root_mode", if (enabled) PREVIEW_ADB_ROOT_ALWAYS else 0)
            }
            AdbRootController.setPreviewState(enabled, isAdbRootZnInjectionEnabled)
            return
        }
        AdbRootController.setEnabled(enabled)
    }

    fun toggleAdbRootZnInjection() {
        val newState = !isAdbRootZnInjectionEnabled
        if (uiDebugMode) {
            previewSettings?.edit { putBoolean("adb_root_zn_injection", newState) }
            AdbRootController.setPreviewState(isAdbRootEnabled == true, newState)
            return
        }
        AdbRootController.setZnInjection(newState)
    }

    fun consumeAdbRootFeedback(seq: Long) {
        AdbRootController.consumeFeedback(seq)
    }

    fun batchUpdate(targetMode: Int, context: Context) {
        viewModelScope.launch(Dispatchers.IO) {
            if (uiDebugMode) {
                previewSettings?.edit { putInt("default_mode", targetMode) }
                fullList.forEach {
                    it.defaultFlags = targetMode
                    if (it.flags and rikka.sui.server.SuiConfig.MASK_PERMISSION == 0) {
                        it.effectiveFlags = targetMode
                    }
                }
                displayList()
                return@launch
            }

            try {
                BridgeServiceClient.batchUpdateUnconfigured(targetMode)
            } catch (e: Throwable) {
                Log.e("SuiViewModel", "update failed", e)
                appList.postValue(Resource.error(e, null))
                return@launch
            }
            reload(context)
        }
    }

    fun reload(context: Context) {
        reloadJob?.cancel()
        appList.postValue(Resource.loading(null))

        if (uiDebugMode) {
            val prefs = context.getSharedPreferences(previewPrefs, Context.MODE_PRIVATE)
            previewSettings = prefs
            showOnlyShizukuApps = prefs.getBoolean("show_only_shizuku", showOnlyShizukuApps)
            isMonetEnabled = UiStyleSettings.isMonetEnabled(context)
            isLegacyShizukuBinderCompatEnabled = prefs.getBoolean("legacy_compat", false)
            isKsuNoEscapeEnabled = prefs.getBoolean("ksu_no_escape", false)
            AdbRootController.setPreviewState(
                prefs.getInt("adb_root_mode", 0) == PREVIEW_ADB_ROOT_ALWAYS,
                prefs.getBoolean("adb_root_zn_injection", false),
            )
            reloadJob = viewModelScope.launch(Dispatchers.IO) {
                val fakeData = createFakeAppList()
                fullList.clear()
                fullList.addAll(fakeData)
                displayList()
            }
            return
        }

        reloadJob = viewModelScope.launch(Dispatchers.IO) {
            val pm = context.packageManager
            try {
                val settingsGeneration = withContext(Dispatchers.Main.immediate) {
                    AdbRootController.beginSettingsRefresh()
                }
                if (!hasLoadedGlobalSettings || settingsGeneration != null) {
                    val flags = BridgeServiceClient.getGlobalSettingsOrNull()
                    if (flags != null && !hasLoadedGlobalSettings) {
                        showOnlyShizukuApps = (flags and BridgeServiceClient.FLAG_SHOW_ONLY_SHIZUKU_APPS) != 0
                        isMonetEnabled = (flags and BridgeServiceClient.FLAG_MONET_DISABLED) == 0
                        isLegacyShizukuBinderCompatEnabled =
                            (flags and BridgeServiceClient.FLAG_LEGACY_SHIZUKU_BINDER_COMPAT) != 0
                        isKsuNoEscapeEnabled = (flags and BridgeServiceClient.FLAG_KSU_NO_ESCAPE) != 0
                        hasLoadedGlobalSettings = true
                    }
                    if (settingsGeneration != null) {
                        val confirmed = if (flags == null) {
                            BridgeServiceClient.ADB_ROOT_CONFIRMED_UNKNOWN
                        } else {
                            BridgeServiceClient.getAdbRootConfirmedEnabled()
                        }
                        withContext(Dispatchers.Main.immediate) {
                            AdbRootController.onSettingsLoaded(settingsGeneration, flags, confirmed)
                        }
                    }
                }

                val result = BridgeServiceClient.getApplications(-1, showOnlyShizukuApps)
                if (result.isNotEmpty()) {
                    val labelDispatcher = Dispatchers.IO.limitedParallelism(4)
                    coroutineScope {
                        result.mapNotNull { app ->
                            val applicationInfo = app?.packageInfo?.applicationInfo ?: return@mapNotNull null
                            async(labelDispatcher) {
                                app.label = try {
                                    applicationInfo.loadLabel(pm)
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: RuntimeException) {
                                    applicationInfo.packageName
                                }
                            }
                        }.awaitAll()
                    }
                }

                fullList.clear()
                fullList.addAll(result)

                displayList()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e("SuiViewModel", "Failed to load application list", e)
                appList.postValue(Resource.error(e, null))
            }
        }
    }

    fun cancelReload() {
        reloadJob?.cancel()
        reloadJob = null
        appList.postValue(Resource.success(buildDisplayList()))
    }

    private fun createFakeAppList(): List<AppInfo> {
        val names = listOf(
            "Ciallo", "0721", "0d00", "小潼", "xiaotong",
            "测试QQ", "91av", "糖心vlog", "禁漫天堂", "哔咔",
            "AcFun(伪)", "伪萌娘百科", "喵喵喵", "测试新闻阅读器", "虚拟地图",
            "伪联系人", "虚构记事本", "测试QQ浏览器", "假计算器", "虚拟音乐盒",
            "FakeWeChat", "仿微博", "虚拟支付宝", "TestGame", "假装抖音",
            "仿快手Lite", "测试天气通", "伪知乎", "虚构邮箱", "假浏览器",
            "模拟短信", "测试电话", "虚拟文件管理器", "仿酷狗音乐", "假设记账本",
            "虚拟Steam", "测试百度网盘", "仿Telegram", "虚构推特", "假装网易云",
            "伪系统设置", "测试图库", "虚拟录音机", "假相机", "伪Chrome",
            "虚拟记事贴", "测试视频播放器", "仿哔哩哔哩", "假购物App", "虚构新闻中心",
        )

        return names.mapIndexed { index, name ->
            val pkg = "com.example.fakeapp${index + 1}"
            AppInfo().apply {
                packageInfo = PackageInfo().apply {
                    packageName = pkg
                    applicationInfo = ApplicationInfo().apply {
                        nonLocalizedLabel = name
                        this.packageName = pkg
                    }
                }
                label = name
                flags = 0
                effectiveFlags = 0
                defaultFlags = previewSettings?.getInt("default_mode", 0) ?: 0
                effectiveFlags = defaultFlags
            }
        }
    }

    companion object {
        // Preserve the preview preference value; the removed next-boot mode was 1.
        private const val PREVIEW_ADB_ROOT_ALWAYS = 2
    }
}
