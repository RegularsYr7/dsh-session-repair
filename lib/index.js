// 构建产物入口：源码即产物，lib 只做转发，避免两份实现漂移。
export { name, inject, apply, resolveDshHome, locateSessionLog, diagnoseLog, repairRecords } from '../src/index.js'
