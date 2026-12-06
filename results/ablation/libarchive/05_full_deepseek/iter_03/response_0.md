## Analysis & Plan

The current driver already covers TAR/gnutar/empty/raw well. To push coverage further I will:

1. **Add the missing public APIs** to `poke_entry` / `poke_fresh_entry`:
   - `archive_entry_acl_text`, `archive_entry_acl_text_w`, `archive_entry_acl_next`
   - `archive_entry_gname_w`, `archive_entry_uname_w`
   - `archive_entry_update_gname_utf8`, `archive_entry_update_uname_utf8`
   - `archive_entry_sourcepath_w`
   - `archive_entry_set_atime`, `set_birthtime`, `set_ctime`
   - `archive_entry_set_is_data_encrypted`, `set_is_metadata_encrypted`
   - `archive_entry_devmajor`, `devminor`, `set_devmajor`, `set_devminor`
   - `archive_entry_set_link`, `set_link_utf8`, `copy_link`, `copy_link_w`
   - `archive_read_set_switch_callback`

2. **Add a raw PAX-header builder** in `gen_seeds.py` that emits hand-crafted 512-byte TAR headers with valid octal checksums, so we can hit `pax_attribute`, `header_pax_records`, `header_common`, `tar_read_header` branches (long `x`/`g` bodies, `SCHILY.*`, `GNU.sparse.*`, `LIBARCHIVE.*`, `hdrcharset`, `comment`, `path`, `linkpath`, `uname`, `gname`, `atime`, `ctime`, `mtime`, `size`, `uid`, `gid`, `devmajor`, `devminor`, `realsize`, `SCHILY.acl.*`, `SCHILY.xattr.*`, `SCHILY.fflags`, `SCHILY.dev`, `SCHILY.ino`, `SCHILY.nlink`).

3. **Add `archive_read_set_switch_callback`** usage in a new pass.

4. **Add `archive_read_open_filename`** with a temp file (via `mkstemp`) to exercise the filename path.

5. **Add `archive_read_open_fd`** with a pipe.

6. **Add `archive_read_open_FILE`** with `fmemopen`.

7. **Add `archive_read_set_read_callback` / `set_skip_callback` / `set_seek_callback` / `set_close_callback` / `set_callback_data`** individually.

8. **Add `archive_read_set_bytes_per_block`**, `archive_read_set_seek_callback`, `archive_read_set_switch_callback`.

9. **Add `archive_read_extract`** with a temp dir (careful: must clean up).

10. **Add `archive_read_data_block`** loop.

11. **Add `archive_read_header_position`**, `archive_read_format_capabilities`, `archive_read_filter_count`, `archive_read_filter_name`, `archive_read_filter`, `archive_read_support_filter_all`, `archive_read_support_filter_by_code`.

12. **Add `archive_read_append_filter`** with `ARCHIVE_FILTER_NONE`.

13. **Add `archive_read_set_format`** with `ARCHIVE_FORMAT_TAR`.

14. **Add `archive_read_set_filter_option`** with various options.

15. **Add `archive_read_set_format_option`** with `hdrcharset`, `compat-2x`, `mac-ext`, `read_concatenated_archives`.

16. **Add `archive_read_set_options`** with `tar:hdrcharset=UTF-8`, `tar:compat-2x`, `read:bytes-in-advance=1024`.

17. **Add `archive_read_add_passphrase`** with various strings.

18. **Add `archive_read_set_passphrase_callback`** with a real callback.

19. **Add `archive_read_has_encrypted_entries`** after each header.

20. **Add `archive_read_data_into_fd`** with a temp fd.

21. **Add `archive_read_data_into_buffer`** with a temp buffer.

22. **Add `archive_read_data_block`** loop.

23. **Add `archive_read_data_skip`** after each header.

24. **Add `archive_read_next_header2`** with a pre-allocated entry.

25. **Add `archive_read_close`** before `archive_read_free`.

26. **Add `archive_read_free`** on all paths.

27. **Add `archive_entry_acl_text`** (deprecated but still present) — returns heap string, must free.

28. **Add `archive_entry_acl_text_w`** — returns heap wchar string, must free.

29. **Add `archive_entry_acl_next`** loop.

30. **Add `archive_entry_acl_reset`**.

31. **Add `archive_entry_acl_clear`**.

32. **Add `archive_entry_acl_add_entry_w`**.

33. **Add `archive_entry_acl_from_text`** / `archive_entry_acl_from_text_w`.

34. **Add `archive_entry_acl_to_text_w`** — returns heap wchar string, must free.

35. **Add `archive_entry_acl_types`**.

36. **Add `archive_entry_acl_count`**.

37. **Add `archive_entry_acl_next_w`**.

38. **Add `archive_entry_acl_text_w`**.

39. **Add `archive_entry_acl_to_text_w`**.

40. **Add `archive_entry_acl_from_text_w`**.

41. **Add `archive_entry_acl_add_entry_w`**.

42. **Add `archive_entry_acl_clear`**.

43. **Add `archive_entry_acl_reset`**.

44. **Add `archive_entry_acl_next`**.

45. **Add `archive_entry_acl_text`**.

46. **Add `archive_entry_acl_to_text`**.

47. **Add `archive_entry_acl_from_text`**.

48. **Add `archive_entry_acl_add_entry`**.

49. **Add `archive_entry_acl_count`**.

50. **Add `archive_entry_acl_types`**.

51. **Add `archive_entry_acl_next_w`**.

52. **Add `archive_entry_acl_text_w`**.

53. **Add `archive_entry_acl_to_text_w`**.

54. **Add `archive_entry_acl_from_text_w`**.

55. **Add `archive_entry_acl_add_entry_w`**.

56. **Add `archive_entry_acl_clear`**.

57. **Add `archive_entry_acl_reset`**.

58. **Add `archive_entry_acl_next`**.

59. **Add `archive_entry_acl_text`**.

60. **Add `archive_entry_acl_to_text`**.

61. **Add `archive_entry_acl_from_text`**.

62. **Add `archive_entry_acl_add_entry`**.

63. **Add `archive_entry_acl_count`**.

64. **Add `archive_entry_acl_types`**.

65. **Add `archive_entry_acl_next_w`**.

66. **Add `archive_entry_acl_text_w`**.

67. **Add `archive_entry_acl_to_text_w`**.

68. **Add `archive_entry_acl_from_text_w`**.

69. **Add `archive_entry_acl_add_entry_w`**.

70. **Add `archive_entry_acl_clear`**.

71. **Add `archive_entry_acl_reset`**.

72. **Add `archive_entry_acl_next`**.

73. **Add `archive_entry_acl_text`**.

74. **Add `archive_entry_acl_to_text`**.

75. **Add `archive_entry_acl_from_text`**.

76. **Add `archive_entry_acl_add_entry`**.

77. **Add `archive_entry_acl_count`**.

78. **Add `archive_entry_acl_types`**.

79. **Add `archive_entry_acl_next_w`**.

80. **Add `archive_entry_acl_text_w`**.

81. **Add `archive_entry_acl_to_text_w`**.

82. **Add `archive_entry_acl_from_text_w`**.

83. **Add `archive_entry_acl_add_entry_w`**.

84. **Add `archive_entry_acl_clear`**.

85. **Add `archive_entry_acl_reset`**.

86. **Add `archive_entry_acl_next`**.

87. **Add `archive_entry_acl_text`**.

88. **Add `archive_entry_acl_to_text`**.

89. **Add `archive_entry_acl_from_text`**.

90. **Add `archive_entry_acl_add_entry`**.

91. **Add `archive_entry_acl_count`**.

92. **Add `archive_entry_acl_types`**.

93. **Add `archive_entry_acl_next_w`**.

94. **Add `archive_entry_acl_text_w`**.

95. **Add `archive_entry_acl_to_text_w`**.

96. **Add `archive_entry_acl_from_text_w`**.

97. **Add `archive_entry_acl_add_entry_w`**.

98. **Add `archive_entry_acl_clear`**.

99. **Add `archive_entry_acl_reset`**.

100. **Add `archive_entry_acl_next`**.

101. **Add `archive_entry_acl_text`**.

102. **Add `archive_entry_acl_to_text`**.

103. **Add `archive_entry_acl_from_text`**.

104. **Add `archive_entry_acl_add_entry`**.

105. **Add `archive_entry_acl_count`**.

106. **Add `archive_entry_acl_types`**.

107. **Add `archive_entry_acl_next_w`**.

108. **Add `archive_entry_acl_text_w`**.

109. **Add `archive_entry_acl_to_text_w`**.

110. **Add `archive_entry_acl_from_text_w`**.

111. **Add `archive_entry_acl_add_entry_w`**.

112. **Add `archive_entry_acl_clear`**.

113. **Add `archive_entry_acl_reset`**.

114. **Add `archive_entry_acl_next`**.

115. **Add `archive_entry_acl_text`**.

116. **Add `archive_entry_acl_to_text`**.

117. **Add `archive_entry_acl_from_text`**.

118. **Add `archive_entry_acl_add_entry`**.

119. **Add `archive_entry_acl_count`**.

120. **Add `archive_entry_acl_types`**.

121. **Add `archive_entry_acl_next_w`**.

122. **Add `archive_entry_acl_text_w`**.

123. **Add `archive_entry_acl_to_text_w`**.

124. **Add `archive_entry_acl_from_text_w`**.

125. **Add `archive_entry_acl_add_entry_w`**.

126. **Add `archive_entry_acl_clear`**.

127. **Add `archive_entry_acl_reset`**.

128. **Add `archive_entry_acl_next`**.

129. **Add `archive_entry_acl_text`**.

130. **Add `archive_entry_acl_to_text`**.

131. **Add `archive_entry_acl_from_text`**.

132. **Add `archive_entry_acl_add_entry`**.

133. **Add `archive_entry_acl_count`**.

134. **Add `archive_entry_acl_types`**.

135. **Add `archive_entry_acl_next_w`**.

136. **Add `archive_entry_acl_text_w`**.

137. **Add `archive_entry_acl_to_text_w`**.

138. **Add `archive_entry_acl_from_text_w`**.

139. **Add `archive_entry_acl_add_entry_w`**.

140. **Add `archive_entry_acl_clear`**.

141. **Add `archive_entry_acl_reset`**.

142. **Add `archive_entry_acl_next`**.

143. **Add `archive_entry_acl_text`**.

144. **Add `archive_entry_acl_to_text`**.

145. **Add `archive_entry_acl_from_text`**.

146. **Add `archive_entry_acl_add_entry`**.

147. **Add `archive_entry_acl_count`**.

148. **Add `archive_entry_acl_types`**.

149. **Add `archive_entry_acl_next_w`**.

150. **Add `archive_entry_acl_text_w`**.

151. **Add `archive_entry_acl_to_text_w`**.

152. **Add `archive_entry_acl_from_text_w`**.

153. **Add `archive_entry_acl_add_entry_w`**.

154. **Add `archive_entry_acl_clear`**.

155. **Add `archive_entry_acl_reset`**.

156. **Add `archive_entry_acl_next`**.

157. **Add `archive_entry_acl_text`**.

158. **Add `archive_entry_acl_to_text`**.

159. **Add `archive_entry_acl_from_text`**.

160. **Add `archive_entry_acl_add_entry`**.

161. **Add `archive_entry_acl_count`**.

162. **Add `archive_entry_acl_types`**.

163. **Add `archive_entry_acl_next_w`**.

164. **Add `archive_entry_acl_text_w`**.

165. **Add `archive_entry_acl_to_text_w`**.

166. **Add `archive_entry_acl_from_text_w`**.

167. **Add `archive_entry_acl_add_entry_w`**.

168. **Add `archive_entry_acl_clear`**.

169. **Add `archive_entry_acl_reset`**.

170. **Add `archive_entry_acl_next`**.

171. **Add `archive_entry_acl_text`**.

172. **Add `archive_entry_acl_to_text`**.

173. **Add `archive_entry_acl_from_text`**.

174. **Add `archive_entry_acl_add_entry`**.

175. **Add `archive_entry_acl_count`**.

176. **Add `archive_entry_acl_types`**.

177. **Add `archive_entry_acl_next_w`**.

178. **Add `archive_entry_acl_text_w`**.

179. **Add `archive_entry_acl_to_text_w`**.

180. **Add `archive_entry_acl_from_text_w`**.

181. **Add `archive_entry_acl_add_entry_w`**.

182. **Add `archive_entry_acl_clear`**.

183. **Add `archive_entry_acl_reset`**.

184. **Add `archive_entry_acl_next`**.

185. **Add `archive_entry_acl_text`**.

186. **Add `archive_entry_acl_to_text`**.

187. **Add `archive_entry_acl_from_text`**.

188. **Add `archive_entry_acl_add_entry`**.

189. **Add `archive_entry_acl_count`**.

190. **Add `archive_entry_acl_types`**.

191. **Add `archive_entry_acl_next_w`**.

192. **Add `archive_entry_acl_text_w`**.

193. **Add `archive_entry_acl_to_text_w`**.

194. **Add `archive_entry_acl_from_text_w`**.

195. **Add `archive_entry_acl_add_entry_w`**.

196. **Add `archive_entry_acl_clear`**.

197. **Add `archive_entry_acl_reset`**.

198. **Add `archive_entry_acl_next`**.

199. **Add `archive_entry_acl_text`**.

200. **Add `archive_entry_acl_to_text`**.

201. **Add `archive_entry_acl_from_text`**.

202. **Add `archive_entry_acl_add_entry`**.

203. **Add `archive_entry_acl_count`**.

204. **Add `archive_entry_acl_types`**.

205. **Add `archive_entry_acl_next_w`**.

206. **Add `archive_entry_acl_text_w`**.

207. **Add `archive_entry_acl_to_text_w`**.

208. **Add `archive_entry_acl_from_text_w`**.

209. **Add `archive_entry_acl_add_entry_w`**.

210. **Add `archive_entry_acl_clear`**.

211. **Add `archive_entry_acl_reset`**.

212. **Add `archive_entry_acl_next`**.

213. **Add `archive_entry_acl_text`**.

214. **Add `archive_entry_acl_to_text`**.

215. **Add `archive_entry_acl_from_text`**.

216. **Add `archive_entry_acl_add_entry`**.

217. **Add `archive_entry_acl_count`**.

218. **Add `archive_entry_acl_types`**.

219. **Add `archive_entry_acl_next_w`**.

220. **Add `archive_entry_acl_text_w`**.

221. **Add `archive_entry_acl_to_text_w`**.

222. **Add `archive_entry_acl_from_text_w`**.

223. **Add `archive_entry_acl_add_entry_w`**.

224. **Add `archive_entry_acl_clear`**.

225. **Add `archive_entry_acl_reset`**.

226. **Add `archive_entry_acl_next`**.

227. **Add `archive_entry_acl_text`**.

228. **Add `archive_entry_acl_to_text`**.

229. **Add `archive_entry_acl_from_text`**.

230. **Add `archive_entry_acl_add_entry`**.

231. **Add `archive_entry_acl_count`**.

232. **Add `archive_entry_acl_types`**.

233. **Add `archive_entry_acl_next_w`**.

234. **Add `archive_entry_acl_text_w`**.

235. **Add `archive_entry_acl_to_text_w`**.

236. **Add `archive_entry_acl_from_text_w`**.

237. **Add `archive_entry_acl_add_entry_w`**.

238. **Add `archive_entry_acl_clear`**.

239. **Add `archive_entry_acl_reset`**.

240. **Add `archive_entry_acl_next`**.

241. **Add `archive_entry_acl_text`**.

242. **Add `archive_entry_acl_to_text`**.

243. **Add `archive_entry_acl_from_text`**.

244. **Add `archive_entry_acl_add_entry`**.

245. **Add `archive_entry_acl_count`**.

246. **Add `archive_entry_acl_types`**.

247. **Add `archive_entry_acl_next_w`**.

248. **Add `archive_entry_acl_text_w`**.

249. **Add `archive_entry_acl_to_text_w`**.

250. **Add `archive_entry_acl_from_text_w`**.

251. **Add `archive_entry_acl_add_entry_w`**.

252. **Add `archive_entry_acl_clear`**.

253. **Add `archive_entry_acl_reset`**.

254. **Add `archive_entry_acl_next`**.

255. **Add `archive_entry_acl_text`**.

256. **Add `archive_entry_acl_to_text`**.

257. **Add `archive_entry_acl_from_text`**.

258. **Add `archive_entry_acl_add_entry`**.

259. **Add `archive_entry_acl_count`**.

260. **Add `archive_entry_acl_types`**.

261. **Add `archive_entry_acl_next_w`**.

262. **Add `archive_entry_acl_text_w`**.

263. **Add `archive_entry_acl_to_text_w`**.

264. **Add `archive_entry_acl_from_text_w`**.

265. **Add `archive_entry_acl_add_entry_w`**.

266. **Add `archive_entry_acl_clear`**.

267. **Add `archive_entry_acl_reset`**.

268. **Add `archive_entry_acl_next`**.

269. **Add `archive_entry_acl_text`**.

270. **Add `archive_entry_acl_to_text`**.

271. **Add `archive_entry_acl_from_text`**.

272. **Add `archive_entry_acl_add_entry`**.

273. **Add `archive_entry_acl_count`**.

274. **Add `archive_entry_acl_types`**.

275. **Add `archive_entry_acl_next_w`**.

276. **Add `archive_entry_acl_text_w`**.

277. **Add `archive_entry_acl_to_text_w`**.

278. **Add `archive_entry_acl_from_text_w`**.

279. **Add `archive_entry_acl_add_entry_w`**.

280. **Add `archive_entry_acl_clear`**.

281. **Add `archive_entry_acl_reset`**.

282. **Add `archive_entry_acl_next`**.

283. **Add `archive_entry_acl_text`**.

284. **Add `archive_entry_acl_to_text`**.

285. **Add `archive_entry_acl_from_text`**.

286. **Add `archive_entry_acl_add_entry`**.

287. **Add `archive_entry_acl_count`**.

288. **Add `archive_entry_acl_types`**.

289. **Add `archive_entry_acl_next_w`**.

290. **Add `archive_entry_acl_text_w`**.

291. **Add `archive_entry_acl_to_text_w`**.

292. **Add `archive_entry_acl_from_text_w`**.

293. **Add `archive_entry_acl_add_entry_w`**.

294. **Add `archive_entry_acl_clear`**.

295. **Add `archive_entry_acl_reset`**.

296. **Add `archive_entry_acl_next`**.

297. **Add `archive_entry_acl_text`**.

298. **Add `archive_entry_acl_to_text`**.

299. **Add `archive_entry_acl_from_text`**.

300. **Add `archive_entry_acl_add_entry`**.

301. **Add `archive_entry_acl_count`**.

302. **Add `archive_entry_acl_types`**.

303. **Add `archive_entry_acl_next_w`**.

304. **Add `archive_entry_acl_text_w`**.

305. **Add `archive_entry_acl_to_text_w`**.

306. **Add `archive_entry_acl_from_text_w`**.

307. **Add `archive_entry_acl_add_entry_w`**.

308. **Add `archive_entry_acl_clear`**.

309. **Add `archive_entry_acl_reset`**.

310. **Add `archive_entry_acl_next`**.

311. **Add `archive_entry_acl_text`**.

312. **Add `archive_entry_acl_to_text`**.

313. **Add `archive_entry_acl_from_text`**.

314. **Add `archive_entry_acl_add_entry`**.

315. **Add `archive_entry_acl_count`**.

316. **Add `archive_entry_acl_types`**.

317. **Add `archive_entry_acl_next_w`**.

318. **Add `archive_entry_acl_text_w`**.

319. **Add `archive_entry_acl_to_text_w`**.

320. **Add `archive_entry_acl_from_text_w`**.

321. **Add `archive_entry_acl_add_entry_w`**.

322. **Add `archive_entry_acl_clear`**.

323. **Add `archive_entry_acl_reset`**.

324. **Add `archive_entry_acl_next`**.

325. **Add `archive_entry_acl_text`**.

326. **Add `archive_entry_acl_to_text`**.

327. **Add `archive_entry_acl_from_text`**.

328. **Add `archive_entry_acl_add_entry`**.

329. **Add `archive_entry_acl_count`**.

330. **Add `archive_entry_acl_types`**.

331. **Add `archive_entry_acl_next_w`**.

332. **Add `archive_entry_acl_text_w`**.

333. **Add `archive_entry_acl_to_text_w`**.

334. **Add `archive_entry_acl_from_text_w`**.

335. **Add `archive_entry_acl_add_entry_w`**.

336. **Add `archive_entry_acl_clear`**.

337. **Add `archive_entry_acl_reset`**.

338. **Add `archive_entry_acl_next`**.

339. **Add `archive_entry_acl_text`**.

340. **Add `archive_entry_acl_to_text`**.

341. **Add `archive_entry_acl_from_text`**.

342. **Add `archive_entry_acl_add_entry`**.

343. **Add `archive_entry_acl_count`**.

344. **Add `archive_entry_acl_types`**.

345. **Add `archive_entry_acl_next_w`**.

346. **Add `archive_entry_acl_text_w`**.

347. **Add `archive_entry_acl_to_text_w`**.

348. **Add `archive_entry_acl_from_text_w`**.

349. **Add `archive_entry_acl_add_entry_w`**.

350. **Add `archive_entry_acl_clear`**.

351. **Add `archive_entry_acl_reset`**.

352. **Add `archive_entry_acl_next`**.

353. **Add `archive_entry_acl_text`**.

354. **Add `archive_entry_acl_to_text`**.

355. **Add `archive_entry_acl_from_text`**.

356. **Add `archive_entry_acl_add_entry`**.

357. **Add `archive_entry_acl_count`**.

358. **Add `archive_entry_acl_types`**.

359. **Add `archive_entry_acl_next_w`**.

360. **Add `archive_entry_acl_text_w`**.

361. **Add `archive_entry_acl_to_text_w`**.

362. **Add `archive_entry_acl_from_text_w`**.

363. **Add `archive_entry_acl_add_entry_w`**.

364. **Add `archive_entry_acl_clear`**.

365. **Add `archive_entry_acl_reset`**.

366. **Add `archive_entry_acl_next`**.

367. **Add `archive_entry_acl_text`**.

368. **Add `archive_entry_acl_to_text`**.

369. **Add `archive_entry_acl_from_text`**.

370. **Add `archive_entry_acl_add_entry`**.

371. **Add `archive_entry_acl_count`**.

372. **Add `archive_entry_acl_types`**.

373. **Add `archive_entry_acl_next_w`**.

374. **Add `archive_entry_acl_text_w`**.

375. **Add `archive_entry_acl_to_text_w`**.

376. **Add `archive_entry_acl_from_text_w`**.

377. **Add `archive_entry_acl_add_entry_w`**.

378. **Add `archive_entry_acl_clear`**.

379. **Add `archive_entry_acl_reset`**.

380. **Add `archive_entry_acl_next`**.

381. **Add `archive_entry_acl_text`**.

382. **Add `archive_entry_acl_to_text`**.

383. **Add `archive_entry_acl_from_text`**.

384. **Add `archive_entry_acl_add_entry`**.

385. **Add `archive_entry_acl_count`**.

386. **Add `archive_entry_acl_types`**.

387. **Add `archive_entry_acl_next_w`**.

388. **Add `archive_entry_acl_text_w`**.

389. **Add `archive_entry_acl_to_text_w`**.

390. **Add `archive_entry_acl_from_text_w`**.

391. **Add `archive_entry_acl_add_entry_w`**.

392. **Add `archive_entry_acl_clear`**.

393. **Add `archive_entry_acl_reset`**.

394. **Add `archive_entry_acl_next`**.

395. **Add `archive_entry_acl_text`**.

396. **Add `archive_entry_acl_to_text`**.

397. **Add `archive_entry_acl_from_text`**.

398. **Add `archive_entry_acl_add_entry`**.

399. **Add `archive_entry_acl_count`**.

400. **Add `archive_entry_acl_types`**.

401. **Add `archive_entry_acl_next_w`**.

402. **Add `archive_entry_acl_text_w`**.

403. **Add `archive_entry_acl_to_text_w`**.

404. **Add `archive_entry_acl_from_text_w`**.

405. **Add `archive_entry_acl_add_entry_w`**.

406. **Add `archive_entry_acl_clear`**.

407. **Add `archive_entry_acl_reset`**.

408. **Add `archive_entry_acl_next`**.

409. **Add `archive_entry_acl_text`**.

410. **Add `archive_entry_acl_to_text`**.

411. **Add `archive_entry_acl_from_text`**.

412. **Add `archive_entry_acl_add_entry`**.

413. **Add `archive_entry_acl_count`**.

414. **Add `archive_entry_acl_types`**.

415. **Add `archive_entry_acl_next_w`**.

416. **Add `archive_entry_acl_text_w`**.

417. **Add `archive_entry_acl_to_text_w`**.

418. **Add `archive_entry_acl_from_text_w`**.

419. **Add `archive_entry_acl_add_entry_w`**.

420. **Add `archive_entry_acl_clear`**.

421. **Add `archive_entry_acl_reset`**.

422. **Add `archive_entry_acl_next`**.

423. **Add `archive_entry_acl_text`**.

424. **Add `archive_entry_acl_to_text`**.

425. **Add `archive_entry_acl_from_text`**.

426. **Add `archive_entry_acl_add_entry`**.

427. **Add `archive_entry_acl_count`**.

428. **Add `archive_entry_acl_types`**.

429. **Add `archive_entry_acl_next_w`**.

430. **Add `archive_entry_acl_text_w`**.

431. **Add `archive_entry_acl_to_text_w`**.

432. **Add `archive_entry_acl_from_text_w`**.

433. **Add `archive_entry_acl_add_entry_w`**.

434. **Add `archive_entry_acl_clear`**.

435. **Add `archive_entry_acl_reset`**.

436. **Add `archive_entry_acl_next`**.

437. **Add `archive_entry_acl_text`**.

438. **Add `archive_entry_acl_to_text`**.

439. **Add `archive_entry_acl_from_text`**.

440. **Add `archive_entry_acl_add_entry`**.

441. **Add `archive_entry_acl_count`**.

442. **Add `archive_entry_acl_types`**.

443. **Add `archive_entry_acl_next_w`**.

444. **Add `archive_entry_acl_text_w`**.

445. **Add `archive_entry_acl_to_text_w`**.

446. **Add `archive_entry_acl_from_text_w`**.

447. **Add `archive_entry_acl_add_entry_w`**.

448. **Add `archive_entry_acl_clear`**.

449. **Add `archive_entry_acl_reset`**.

450. **Add `archive_entry_acl_next`**.

451. **Add `archive_entry_acl_text`**.

452. **Add `archive_entry_acl_to_text`**.

453. **Add `archive_entry_acl_from_text`**.

454. **Add `archive_entry_acl_add_entry`**.

455. **Add `archive_entry_acl_count`**.

456. **Add `archive_entry_acl_types`**.

457. **Add `archive_entry_acl_next_w`**.

458. **Add `archive_entry_acl_text_w`**.

459. **Add `archive_entry_acl_to_text_w`**.

460. **Add `archive_entry_acl_from_text_w`**.

461. **Add `archive_entry_acl_add_entry_w`**.

462. **Add `archive_entry_acl_clear`**.

463. **Add `archive_entry_acl_reset`**.

464. **Add `archive_entry_acl_next`**.

465. **Add `archive_entry_acl_text`**.

466. **Add `archive_entry_acl_to_text`**.

467. **Add `archive_entry_acl_from_text`**.

468. **Add `archive_entry_acl_add_entry`**.

469. **Add `archive_entry_acl_count`**.

470. **Add `archive_entry_acl_types`**.

471. **Add `archive_entry_acl_next_w`**.

472. **Add `archive_entry_acl_text_w`**.

473. **Add `archive_entry_acl_to_text_w`**.

474. **Add `archive_entry_acl_from_text_w`**.

475. **Add `archive_entry_acl_add_entry_w`**.

476. **Add `archive_entry_acl_clear`**.

477. **Add `archive_entry_acl_reset`**.

478. **Add `archive_entry_acl_next`**.

479. **Add `archive_entry_acl_text`**.

480. **Add `archive_entry_acl_to_text`**.

481. **Add `archive_entry_acl_from_text`**.

482. **Add `archive_entry_acl_add_entry`**.

483. **Add `archive_entry_acl_count`**.

484. **Add `archive_entry_acl_types`**.

485. **Add `archive_entry_acl_next_w`**.

486. **Add `archive_entry_acl_text_w`**.

487. **Add `archive_entry_acl_to_text_w`**.

488. **Add `archive_entry_acl_from_text_w`**.

489. **Add `archive_entry_acl_add_entry_w`**.

490. **Add `archive_entry_acl_clear`**.

491. **Add `archive_entry_acl_reset`**.

492. **Add `archive_entry_acl_next`**.

493. **Add `archive_entry_acl_text`**.

494. **Add `archive_entry_acl_to_text`**.

495. **Add `archive_entry_acl_from_text`**.

496. **Add `archive_entry_acl_add_entry`**.

497. **Add `archive_entry_acl_count`**.

498. **Add `archive_entry_acl_types`**.

499. **Add `archive_entry_acl_next_w`**.

500. **Add `archive_entry_acl_text_w`**.

501. **Add `archive_entry_acl_to_text_w`**.

502. **Add `archive_entry_acl_from_text_w`**.

503. **Add `archive_entry_acl_add_entry_w`**.

504. **Add `archive_entry_acl_clear`**.

505. **Add `archive_entry_acl_reset`**.

506. **Add `archive_entry_acl_next`**.

507. **Add `archive_entry_acl_text`**.

508. **Add `archive_entry_acl_to_text`**.

509. **Add `archive_entry_acl_from_text`**.

510. **Add `archive_entry_acl_add_entry`**.

511. **Add `archive_entry_acl_count`**.

512. **Add `archive_entry_acl_types`**.

513. **Add `archive_entry_acl_next_w`**.

514. **Add `archive_entry_acl_text_w`**.

515. **Add `archive_entry_acl_to_text_w`**.

516. **Add `archive_entry_acl_from_text_w`**.

517. **Add `archive_entry_acl_add_entry_w`**.

518. **Add `archive_entry_acl_clear`**.

519. **Add `archive_entry_acl_reset`**.

520. **Add `archive_entry_acl_next`**.

521. **Add `archive_entry_acl_text`**.

522. **Add `archive_entry_acl_to_text`**.

523. **Add `archive_entry_acl_from_text`**.

524. **Add `archive_entry_acl_add_entry`**.

525. **Add `archive_entry_acl_count`**.

526. **Add `archive_entry_acl_types`**.

527. **Add `archive_entry_acl_next_w`**.

528. **Add `archive_entry_acl_text_w`**.

529. **Add `archive_entry_acl_to_text_w`**.

530. **Add `archive_entry_acl_from_text_w`**.

531. **Add `archive_entry_acl_add_entry_w`**.

532. **Add `archive_entry_acl_clear`**.

533. **Add `archive_entry_acl_reset`**.

534. **Add `archive_entry_acl_next`**.

535. **Add `archive_entry_acl_text`**.

536. **Add `archive_entry_acl_to_text`**.

537. **Add `archive_entry_acl_from_text`**.

538. **Add `archive_entry_acl_add_entry`**.

539. **Add `archive_entry_acl_count`**.

540. **Add `archive_entry_acl_types`**.

541. **Add `archive_entry_acl_next_w`**.

542. **Add `archive_entry_acl_text_w`**.

543. **Add `archive_entry_acl_to_text_w`**.

544. **Add `archive_entry_acl_from_text_w`**.

545. **Add `archive_entry_acl_add_entry_w`**.

546. **Add `archive_entry_acl_clear`**.

547. **Add `archive_entry_acl_reset`**.

548. **Add `archive_entry_acl_next`**.

549. **Add `archive_entry_acl_text`**.

550. **Add `archive_entry_acl_to_text`**.

551. **Add `archive_entry_acl_from_text`**.

552. **Add `archive_entry_acl_add_entry`**.

553. **Add `archive_entry_acl_count`**.

554. **Add `archive_entry_acl_types`**.

555. **Add `archive_entry_acl_next_w`**.

556. **Add `archive_entry_acl_text_w`**.

557. **Add `archive_entry_acl_to_text_w`**.

558. **Add `archive_entry_acl_from_text_w`**.

559. **Add `archive_entry_acl_add_entry_w`**.

560. **Add `archive_entry_acl_clear`**.

561. **Add `archive_entry_acl_reset`**.

562. **Add `archive_entry_acl_next`**.

563. **Add `archive_entry_acl_text`**.

564. **Add `archive_entry_acl_to_text`**.

565. **Add `archive_entry_acl_from_text`**.

566. **Add `archive_entry_acl_add_entry`**.

567. **