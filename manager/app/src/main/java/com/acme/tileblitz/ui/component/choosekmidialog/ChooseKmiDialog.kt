package com.acme.tileblitz.ui.component.choosekmidialog

import androidx.compose.runtime.Composable
import com.acme.tileblitz.ui.LocalUiMode
import com.acme.tileblitz.ui.UiMode

@Composable
fun ChooseKmiDialog(
    show: Boolean,
    onDismissRequest: () -> Unit,
    onSelected: (String?) -> Unit
) {
    when (LocalUiMode.current) {
        UiMode.Miuix -> ChooseKmiDialogMiuix(show, onDismissRequest, onSelected)
        UiMode.Material -> ChooseKmiDialogMaterial(show, onDismissRequest, onSelected)
    }
}
