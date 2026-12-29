/**
 * Integra Contador (SERPRO) — DAS do Simples e do MEI
 * ------------------------------------------------------------
 * O runtime do Base44 nao faz mTLS, e o /authenticate do SERPRO exige o
 * certificado e-CNPJ. Entao o token (access_token + jwt_token) e obtido
 * aqui, com o mesmo A1 ja configurado no gateway, e as chamadas ao
 * Integra Contador saem daqui.
 *
 * Rotas (todas com x-api-key, herdada do middleware do server.js)
 *   GET  /serpro/status                 credenciais e token
 *   POST /serpro/das-mei                { periodoApuracao, dataConsolidacao? }
 *   POST /serpro/das-simples            { periodoApuracao }
 *   POST /serpro/consulta               { idSistema, idServico, endpoint, versaoSistema, dados }
 */
const express = require("express");
const https = require("https");
const zlib = require("zlib");
const forge = require("node-forge");

const router = express.Router();

// o router pode ser montado antes do middleware do server.js: garante JSON e chave
router.use(express.json({ limit: "12mb" }));
router.use((req, res, next) => {
  const esperada = process.env.GATEWAY_API_KEY || "";
  if (!esperada) return next();
  if ((req.get("x-api-key") || "") !== esperada) return res.status(401).json({ error: "nao autorizado" });
  next();
});

const CONSUMER_KEY = process.env.SERPRO_CONSUMER_KEY || "";
const CONSUMER_SECRET = process.env.SERPRO_CONSUMER_SECRET || "";
const CNPJ = String(process.env.SERPRO_CNPJ || process.env.NFSE_CNPJ_PADRAO || "62978287000186").replace(/\D/g, "");

function pfxBase64() {
  return process.env.NFE_PFX_BASE64 || ((process.env.NFE_PFX_B64_1 || "") + (process.env.NFE_PFX_B64_2 || "") + (process.env.NFE_PFX_B64_3 || ""));
}
function senhaPfx() {
  return process.env.NFE_PFX_SENHA || "";
}

let tlsCache = null;
function materialTls() {
  if (tlsCache) return tlsCache;
  const b64 = pfxBase64();
  if (!b64) throw new Error("certificado nao configurado no gateway");
  let der = Buffer.from(b64, "base64");
  if (der.length > 2 && der[0] === 0x1f && der[1] === 0x8b) der = zlib.gunzipSync(der);
  const p12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(der.toString("binary")), senhaPfx());
  const certBags = p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] || [];
  if (!certBags.length) throw new Error("PFX sem certificado");
  const folha =
    certBags.find((b) => {
      const cn = b.cert.subject.getField("CN");
      return cn && /:\d{14}$/.test(cn.value);
    }) || certBags[0];
  const chaveBags = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] || [];
  const chave = chaveBags[0] || (p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] || [])[0];
  if (!chave) throw new Error("PFX sem chave privada");
  tlsCache = {
    cert: forge.pki.certificateToPem(folha.cert),
    key: forge.pki.privateKeyToPem(chave.key),
  };
  return tlsCache;
}

function requisitar({ host, path, method = "POST", headers = {}, body = null, tls = false }) {
  return new Promise((resolve, reject) => {
    const opcoes = { host, path, method, headers: { ...headers } };
    if (body) opcoes.headers["Content-Length"] = Buffer.byteLength(body);
    if (tls) {
      const m = materialTls();
      opcoes.cert = m.cert;
      opcoes.key = m.key;
    }
    const req = https.request(opcoes, (res) => {
      let dados = "";
      res.on("data", (c) => (dados += c));
      res.on("end", () => {
        let json = null;
        try {
          json = JSON.parse(dados);
        } catch (e) {}
        resolve({ status: res.statusCode, body: json, texto: dados });
      });
    });
    req.on("error", reject);
    req.setTimeout(120000, () => req.destroy(new Error("timeout no SERPRO")));
    if (body) req.write(body);
    req.end();
  });
}

let tokenCache = { access: null, jwt: null, exp: 0 };

async function token() {
  if (tokenCache.jwt && Date.now() < tokenCache.exp - 120000) return tokenCache;
  if (!CONSUMER_KEY || !CONSUMER_SECRET) throw new Error("SERPRO_CONSUMER_KEY/SECRET nao configurados no gateway");
  const basic = Buffer.from(`${CONSUMER_KEY}:${CONSUMER_SECRET}`).toString("base64");
  const r = await requisitar({
    host: "autenticacao.sapi.serpro.gov.br",
    path: "/authenticate",
    method: "POST",
    headers: {
      Authorization: `Basic ${basic}`,
      "Role-Type": "TERCEIROS",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: "grant_type=client_credentials",
    tls: true,
  });
  if (r.status !== 200 || !r.body || !r.body.jwt_token) {
    throw new Error(`falha na autenticacao SERPRO (${r.status}): ${(r.body && r.body.message) || r.texto.slice(0, 200)}`);
  }
  tokenCache = {
    access: r.body.access_token,
    jwt: r.body.jwt_token,
    exp: Date.now() + (Number(r.body.expires_in || 7200) * 1000),
  };
  return tokenCache;
}

async function integra({ endpoint, idSistema, idServico, versaoSistema = "1.0", dados, contribuinte }) {
  const t = await token();
  const corpo = {
    contratante: { numero: CNPJ, tipo: 2 },
    autorPedidoDados: { numero: CNPJ, tipo: 2 },
    contribuinte: { numero: String(contribuinte || CNPJ).replace(/\D/g, ""), tipo: 2 },
    pedidoDados: {
      idSistema,
      idServico,
      versaoSistema,
      dados: typeof dados === "string" ? dados : JSON.stringify(dados || {}),
    },
  };
  const r = await requisitar({
    host: "gateway.apiserpro.serpro.gov.br",
    path: `/integra-contador/v1/${endpoint}`,
    method: "POST",
    headers: {
      Authorization: `Bearer ${t.access}`,
      jwt_token: t.jwt,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(corpo),
  });
  const msgs = (r.body && r.body.mensagens) || [];
  let dadosRetorno = r.body ? r.body.dados : null;
  if (typeof dadosRetorno === "string") {
    try {
      dadosRetorno = JSON.parse(dadosRetorno);
    } catch (e) {}
  }
  return {
    ok: r.status === 200 && !msgs.some((m) => String(m.codigo || "").toLowerCase().includes("erro")),
    status: r.status,
    mensagens: msgs,
    dados: dadosRetorno,
  };
}

function periodo(v) {
  const s = String(v || "").replace(/\D/g, "");
  if (!/^\d{6}$/.test(s)) throw new Error("periodoApuracao deve ser AAAAMM");
  return s;
}

router.get("/serpro/status", async (req, res) => {
  const info = {
    credenciais_configuradas: Boolean(CONSUMER_KEY && CONSUMER_SECRET),
    cnpj: CNPJ,
    certificado_configurado: Boolean(pfxBase64()),
    token: false,
    erro: null,
  };
  try {
    await token();
    info.token = true;
    info.expira_em = new Date(tokenCache.exp).toISOString();
  } catch (e) {
    info.erro = e.message;
  }
  res.status(info.token ? 200 : 500).json(info);
});

router.post("/serpro/das-mei", async (req, res) => {
  try {
    const body = req.body || {};
    const r = await integra({
      endpoint: "Emitir",
      idSistema: "PGMEI",
      idServico: "GERARDASPDF21",
      dados: {
        periodoApuracao: periodo(body.periodoApuracao),
        ...(body.dataConsolidacao ? { dataConsolidacao: String(body.dataConsolidacao).replace(/\D/g, "") } : {}),
      },
      contribuinte: body.cnpj,
    });
    const lista = Array.isArray(r.dados) ? r.dados : [];
    const das = lista.map((item) => {
      const det = Array.isArray(item.detalhamento) ? item.detalhamento : item.detalhamento ? [item.detalhamento] : [];
      return {
        cnpj: item.cnpjCompleto,
        razao_social: item.razaoSocial,
        pdf_base64: item.pdf || null,
        detalhes: det.map((d) => ({
          periodo_apuracao: d.periodoApuracao,
          numero_documento: d.numeroDocumento,
          data_vencimento: d.dataVencimento,
          data_limite: d.dataLimiteAcolhimento,
          valores: d.valores || null,
          composicao: d.composicao || [],
          observacao: d.observacao2 || null,
        })),
      };
    });
    res.status(r.status === 200 ? 200 : 400).json({ ok: r.ok, status: r.status, mensagens: r.mensagens, das });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

router.post("/serpro/das-simples", async (req, res) => {
  try {
    const body = req.body || {};
    const r = await integra({
      endpoint: "Emitir",
      idSistema: "PGDASD",
      idServico: "GERARDAS12",
      dados: { periodoApuracao: periodo(body.periodoApuracao) },
      contribuinte: body.cnpj,
    });
    const lista = Array.isArray(r.dados) ? r.dados : [];
    const das = lista.map((item) => {
      const det = Array.isArray(item.detalhamento) ? item.detalhamento : item.detalhamento ? [item.detalhamento] : [];
      return {
        cnpj: item.cnpjCompleto,
        razao_social: item.razaoSocial,
        pdf_base64: item.pdf || null,
        detalhes: det.map((d) => ({
          periodo_apuracao: d.periodoApuracao,
          numero_documento: d.numeroDocumento,
          data_vencimento: d.dataVencimento,
          valores: d.valores || null,
        })),
      };
    });
    res.status(r.status === 200 ? 200 : 400).json({ ok: r.ok, status: r.status, mensagens: r.mensagens, das });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

router.post("/serpro/consulta", async (req, res) => {
  try {
    const body = req.body || {};
    if (!body.idSistema || !body.idServico) return res.status(400).json({ ok: false, erro: "idSistema e idServico sao obrigatorios" });
    const r = await integra({
      endpoint: body.endpoint || "Consultar",
      idSistema: body.idSistema,
      idServico: body.idServico,
      versaoSistema: body.versaoSistema || "1.0",
      dados: body.dados || {},
      contribuinte: body.cnpj,
    });
    res.status(r.status === 200 ? 200 : 400).json(r);
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

module.exports = router;
