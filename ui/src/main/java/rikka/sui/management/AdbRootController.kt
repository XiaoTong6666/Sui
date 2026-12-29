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
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Sui. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2021-2026 Sui Contributors
 */

package rikka.sui.management

import androidx.annotation.MainThread
import androidx.lifecycle.MutableLiveData
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.sui.server.AdbRootConstants
import rikka.sui.util.BridgeServiceClient
import rikka.sui.util.BridgeServiceClient.AdbRootSaveResult
import rikka.sui.util.Log

/**
 * Application-scoped ADB Root operations: rotation or leaving the page must not lose a
 * pending apply result, and overlapping clicks must not cancel each other.
 */
object AdbRootController {
    sealed class Feedback {
        object Saved : Feedback()
        object Unconfirmed : Feedback()
        object Applied : Feedback()
        object WaitingForAdb : Feedback()
        data class NotApplied(val enabled: Boolean) : Feedback()
        object SaveFailed : Feedback()
        object RebootRequired : Feedback()
    }

    data class State(
        val confirmedEnabled: Boolean? = null,
        val savedEnabled: Boolean? = null,
        val znInjectionEnabled: Boolean = false,
        val waitingForAdb: Boolean = false,
        val busy: Boolean = false,
        val feedback: Feedback? = null,
        val feedbackSeq: Long = 0L,
    )

    val state = MutableLiveData(State())

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var settingsGeneration = 0L

    @MainThread
    private fun update(transform: (State) -> State) {
        val current = state.value ?: State()
        val next = transform(current)
        if (next != current) state.value = next
    }

    private fun emit(feedback: Feedback) {
        update { it.copy(feedback = feedback, feedbackSeq = it.feedbackSeq + 1) }
    }

    private fun confirmedFromQuery(query: Int): Boolean? = when (query) {
        0 -> false

        1 -> true

        // Unsupported (older server) or unknown: the saved flag is not a confirmation.
        else -> null
    }

    @MainThread
    fun beginSettingsRefresh(): Long? {
        if (state.value?.busy == true) return null
        return ++settingsGeneration
    }

    @MainThread
    fun onSettingsLoaded(generation: Long, flags: Int?, confirmedQuery: Int) {
        if (generation != settingsGeneration || state.value?.busy == true) return
        if (flags == null) {
            update { it.copy(confirmedEnabled = null, waitingForAdb = false) }
            return
        }
        val saved = (flags and BridgeServiceClient.FLAG_ADB_ROOT_ALWAYS) != 0
        val zn = (flags and BridgeServiceClient.FLAG_ADB_ROOT_ZN_INJECTION) != 0
        // Separate RPCs can straddle an external settings change. A conflicting
        // sample does not confirm the saved value.
        val confirmed = confirmedFromQuery(confirmedQuery)?.takeIf { it == saved }
        update {
            it.copy(
                confirmedEnabled = confirmed,
                savedEnabled = saved,
                znInjectionEnabled = zn,
                waitingForAdb = confirmedQuery == BridgeServiceClient.ADB_ROOT_CONFIRMED_WAITING,
            )
        }
    }

    @MainThread
    fun setPreviewState(enabled: Boolean, znInjection: Boolean) {
        settingsGeneration++
        update {
            it.copy(
                confirmedEnabled = enabled,
                savedEnabled = enabled,
                znInjectionEnabled = znInjection,
                waitingForAdb = false,
            )
        }
    }

    @MainThread
    private fun enqueue(operation: suspend () -> Unit) {
        if (state.value?.busy == true) return
        settingsGeneration++
        update { it.copy(busy = true) }
        scope.launch {
            try {
                operation()
            } catch (e: Throwable) {
                Log.e("AdbRootController", "ADB Root operation failed", e)
            } finally {
                update { it.copy(busy = false) }
            }
        }
    }

    @MainThread
    fun setEnabled(enabled: Boolean) = enqueue {
        val applied = CompletableDeferred<Int>()
        val result = withContext(Dispatchers.IO) {
            BridgeServiceClient.setAdbRootEnabled(enabled) { applied.complete(it) }
        }
        when (result) {
            AdbRootSaveResult.LEGACY_REBOOT -> {
                update { it.copy(savedEnabled = enabled, confirmedEnabled = null, waitingForAdb = false) }
                emit(Feedback.RebootRequired)
            }

            AdbRootSaveResult.ALREADY_ACTIVE -> {
                update { it.copy(savedEnabled = enabled, confirmedEnabled = enabled, waitingForAdb = false) }
                emit(Feedback.Applied)
            }

            AdbRootSaveResult.APPLY_PENDING -> {
                update { it.copy(savedEnabled = enabled, confirmedEnabled = null, waitingForAdb = false) }
                awaitApply(applied, enabled)
            }

            else -> emit(Feedback.SaveFailed)
        }
    }

    @MainThread
    fun setZnInjection(enabled: Boolean) = enqueue {
        val applied = CompletableDeferred<Int>()
        val result = withContext(Dispatchers.IO) {
            BridgeServiceClient.setAdbRootZnInjection(enabled) { applied.complete(it) }
        }
        when (result) {
            AdbRootSaveResult.SAVED_ONLY -> {
                update { it.copy(znInjectionEnabled = enabled) }
                emit(Feedback.Saved)
            }

            AdbRootSaveResult.LEGACY_REBOOT -> {
                update { it.copy(znInjectionEnabled = enabled, confirmedEnabled = null, waitingForAdb = false) }
                emit(if (state.value?.savedEnabled == true) Feedback.RebootRequired else Feedback.Saved)
            }

            AdbRootSaveResult.APPLY_PENDING -> {
                // A backend switch only runs while ADB Root is enabled.
                update { it.copy(savedEnabled = true, confirmedEnabled = null, znInjectionEnabled = enabled, waitingForAdb = false) }
                awaitApply(applied, enabled = true)
            }

            else -> emit(Feedback.SaveFailed)
        }
    }

    private suspend fun awaitApply(applied: CompletableDeferred<Int>, enabled: Boolean) {
        when (withTimeoutOrNull(APPLY_TIMEOUT_MS) { applied.await() }) {
            AdbRootConstants.ADB_ROOT_APPLY_ACTIVE -> {
                update { it.copy(confirmedEnabled = enabled, waitingForAdb = false) }
                emit(Feedback.Applied)
            }

            AdbRootConstants.ADB_ROOT_APPLY_FAILED -> emit(Feedback.NotApplied(enabled))

            AdbRootConstants.ADB_ROOT_APPLY_WAITING -> {
                update { it.copy(confirmedEnabled = null, waitingForAdb = true) }
                emit(Feedback.WaitingForAdb)
            }

            else -> emit(Feedback.Unconfirmed)
        }
    }

    @MainThread
    fun consumeFeedback(seq: Long) {
        update { if (it.feedbackSeq == seq) it.copy(feedback = null) else it }
    }

    private const val APPLY_TIMEOUT_MS = 77_000L
}
