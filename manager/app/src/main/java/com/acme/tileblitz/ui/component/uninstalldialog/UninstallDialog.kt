package com.acme.tileblitz.ui.component.uninstalldialog

import androidx.compose.runtime.Composable
import com.acme.tileblitz.ui.LocalUiMode
import com.acme.tileblitz.ui.UiMode

@Composable
fun UninstallDialog(
    show: Boolean,
    onDismissRequest: () -> Unit
) {
    when (LocalUiMode.current) {
        UiMode.Miuix -> UninstallDialogMiuix(show, onDismissRequest)
        UiMode.Material -> UninstallDialogMaterial(show, onDismissRequest)
    }
}
