package com.acme.tileblitz.data.repository

import com.acme.tileblitz.data.model.Module
import com.acme.tileblitz.data.model.ModuleUpdateInfo

interface ModuleRepository {
    suspend fun getModules(): Result<List<Module>>
    suspend fun checkUpdate(module: Module): Result<ModuleUpdateInfo>
}
