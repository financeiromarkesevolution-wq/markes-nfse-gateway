/**
 * Markes Fiscal Gateway (NFS-e Nacional)
 * ------------------------------------------------------------
 * O runtime do Base44 nao abre TLS com certificado de cliente, entao a
 * emissao passa por este servico: o app envia os dados da nota e o
 * certificado A1; aqui a DPS e montada, assinada (XMLDSig RSA-SHA256),
 * comprimida e transmitida a Sefin Nacional por mTLS.
 *
 * Rotas
 *   GET  /health
 *   GET  /certificado/atual        certificado configurado no gateway (env)
 *   POST /certificado/validar      { pfx_base64, senha }
 *   POST /nfse/emitir              { ambiente, empresa, nota, tomador, servico, valores, certificado }
 *   GET  /nfse/:chave?ambiente=    consulta a nota
 *   POST /nfse/cancelar            { ambiente, chave, motivo, certificado }
 *   GET  /parametros/:ibge?ambiente=
 */
const express = require("express");
const https = require("https");
const zlib = require("zlib");
const crypto = require("crypto");
const forge = require("node-forge");

const app = express();
app.use(express.json({ limit: "12mb" }));
// --- autenticacao simples por chave (x-api-key) ---
const API_KEY = process.env.GATEWAY_API_KEY || "";
app.use((req, res, next) => {
  if (!API_KEY) return next();
  if (req.path === "/health") return next();
  const k = req.get("x-api-key") || "";
  if (k !== API_KEY) return res.status(401).json({ error: "nao autorizado" });
  next();
});


const AMBIENTES = {
  restrita: "https://sefin.producaorestrita.nfse.gov.br/API/SefinNacional",
  producao: "https://sefin.nfse.gov.br/v2",
  producao_v2: "https://sefin.nfse.gov.br/v2",
  producao_api: "https://sefin.nfse.gov.br/API/SefinNacional",
};

const NS_NFSE = "http://www.sped.fazenda.gov.br/nfse";
const DS = "http://www.w3.org/2000/09/xmldsig#";
const C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

/* ------------------------------------------------------------------ */
/* certificado                                                         */
const fs = require("fs");
const PFX_FILE = process.env.NFE_PFX_FILE || "/etc/secrets/certificado.pfx.b64";
let PFX_ENV = process.env.NFE_PFX_BASE64 || ((process.env.NFE_PFX_B64_1 || "") + (process.env.NFE_PFX_B64_2 || "") + (process.env.NFE_PFX_B64_3 || ""));
if (!PFX_ENV) {
  try {
    if (fs.existsSync(PFX_FILE)) PFX_ENV = fs.readFileSync(PFX_FILE, "utf8").trim();
  } catch (e) {
    console.log("nao foi possivel ler o arquivo do certificado:", e.message);
  }
}
const SENHA_ENV = process.env.NFE_PFX_SENHA || "";

/* usa o certificado enviado no pedido ou, se nao vier, o configurado no
   gateway por variavel de ambiente (NFE_PFX_BASE64 / NFE_PFX_SENHA) */
function certDoPedido(certificado) {
  const pfx = (certificado && certificado.pfx_base64) || PFX_ENV;
  const senha = (certificado && certificado.senha) || SENHA_ENV;
  if (!pfx) throw new Error("certificado nao enviado e nenhum certificado configurado no gateway");
  return abrirCertificado(pfx, senha);
}

/* ------------------------------------------------------------------ */
function abrirCertificado(pfxBase64, senha) {
  let der = Buffer.from(pfxBase64, "base64");
  if (der.length > 2 && der[0] === 0x1f && der[1] === 0x8b) der = zlib.gunzipSync(der);
  const asn1 = forge.asn1.fromDer(der.toString("binary"));
  const p12 = forge.pkcs12.pkcs12FromAsn1(asn1, senha);

  const bags = p12.getBags({ bagType: forge.pki.oids.certBag });
  const certBags = bags[forge.pki.oids.certBag] || [];
  if (!certBags.length) throw new Error("PFX sem certificado");

  // o certificado da folha e o que tem o CNPJ no CN e nao e CA
  const folha =
    certBags.find((b) => {
      const cn = b.cert.subject.getField("CN");
      return cn && /:\d{14}$/.test(cn.value);
    }) || certBags[0];

  const chaveBags = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag });
  const chave =
    (chaveBags[forge.pki.oids.pkcs8ShroudedKeyBag] || [])[0] ||
    (p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] || [])[0];
  if (!chave) throw new Error("PFX sem chave privada");

  const cn = (folha.cert.subject.getField("CN") || {}).value || "";
  const cnpj = (cn.match(/:(\d{14})$/) || [])[1] || null;
  const nome = cn.replace(/:\d{14}$/, "").replace(/^\d{8}\s+/, "");

  return {
    pfx: der,
    senha,
    certPem: forge.pki.certificateToPem(folha.cert),
    certDerB64: Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(folha.cert)).getBytes(), "binary").toString("base64"),
    chavePem: forge.pki.privateKeyToPem(chave.key),
    titular: nome,
    cnpj,
    validade: folha.cert.validity.notAfter.toISOString().slice(0, 10),
  };
}

/* ------------------------------------------------------------------ */
/* XML da DPS                                                          */
/* ------------------------------------------------------------------ */
function normalizarData(v) {
  const s = String(v || "").trim();
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(0, 10);
  let m = s.match(/^(\d{4})-(\d{2})$/);
  if (m) return `${m[1]}-${m[2]}-01`;
  m = s.match(/^(\d{2})\/(\d{4})$/);
  if (m) return `${m[2]}-${m[1]}-01`;
  m = s.match(/^(\d{2})\/(\d{2})\/(\d{4})$/);
  if (m) return `${m[3]}-${m[2]}-${m[1]}`;
  m = s.match(/^(\d{4})\/(\d{2})\/(\d{2})$/);
  if (m) return `${m[1]}-${m[2]}-${m[3]}`;
  return "";
}

function soDigitos(v) {
  return String(v || "").replace(/\D/g, "");
}

/* dados do prestador usados quando o app nao envia o campo */
const PREST_PADRAO = {
  ibge: process.env.NFSE_IBGE_PADRAO || "3167202",
  cep: process.env.NFSE_CEP_PADRAO || "35701035",
  logradouro: process.env.NFSE_LOGRADOURO_PADRAO || "Rua",
  numero: process.env.NFSE_NUMERO_PADRAO || "S/N",
  bairro: process.env.NFSE_BAIRRO_PADRAO || "BOM JARDIM",
  op_simples_nacional: process.env.NFSE_OPSIMPLE_PADRAO || "2",
  regime_especial: process.env.NFSE_REGESP_PADRAO || "0",
};

function montarDps(dados) {
  const { empresa, nota, tomador, servico, valores } = dados;
  let ibge = soDigitos(
    empresa.codigo_municipio_ibge || empresa.codigo_ibge || empresa.ibge ||
    empresa.cMun || empresa.municipio_ibge || empresa.codigo_municipio || ""
  );
  if (ibge.length !== 7) ibge = PREST_PADRAO.ibge;
  const cepPrest = soDigitos(empresa.cep) || PREST_PADRAO.cep;
  const bairroPrest = empresa.bairro || PREST_PADRAO.bairro;
  let cnpj = soDigitos(empresa.cnpj || empresa.cnpj_prestador || empresa.documento || "");
  if (cnpj.length !== 14 && cnpj.length !== 11) cnpj = process.env.NFSE_CNPJ_PADRAO || "62978287000186";
  const serie = String(nota.serie || "1").padStart(5, "0");
  const numero = String(nota.numero || 1).padStart(15, "0");
  const tipoInsc = cnpj.length === 14 ? "2" : "1";
  const inscricao = cnpj.length === 14 ? cnpj : cnpj.padStart(14, "0");
  const id = `DPS${ibge}${tipoInsc}${inscricao}${serie}${numero}`;

  const agora = new Date(Date.now() - 3 * 3600 * 1000 - 120 * 1000);
  const dhEmi = agora.toISOString().slice(0, 19) + "-03:00";
  const dCompet = normalizarData(nota.competencia || nota.data_competencia || nota.competencia_mes) || agora.toISOString().slice(0, 10);

  const optante = Number(empresa.op_simples_nacional ?? PREST_PADRAO.op_simples_nacional); // 1 nao, 2 MEI, 3 ME/EPP
  const regimeEspecial = Number(empresa.regime_especial ?? PREST_PADRAO.regime_especial);

  let tomaDoc = soDigitos(
    tomador.documento || tomador.cpf_cnpj || tomador.document || tomador.cnpj_cpf ||
    tomador.cpf || tomador.cnpj || tomador.cpfCnpj || ""
  );
  const tomaTag = tomaDoc.length === 14 ? "CNPJ" : "CPF";
  const tomaTagDest = tomaDoc.length === 14 ? "CNPJ" : "CPF";

  const imPrest = empresa.inscricao_municipal
    ? `<IM>${empresa.inscricao_municipal}</IM>`
    : "";

  const endPrest =
    `<end><endNac><cMun>${ibge}</cMun><CEP>${cepPrest}</CEP></endNac>` +
    `<xLgr>${esc(empresa.logradouro || PREST_PADRAO.logradouro)}</xLgr><nro>${esc(empresa.numero || PREST_PADRAO.numero)}</nro>` +
    `<xBairro>${esc(bairroPrest)}</xBairro></end>`;

  const tribISSQN = Number(valores.trib_issqn ?? 1); // 1 tributavel
  const retISSQN = Number(valores.ret_issqn ?? 1); // 1 nao retido
  const aliquota =
    valores.aliquota != null && optante !== 2
      ? `<pAliq>${Number(valores.aliquota).toFixed(2)}</pAliq>`
      : "";

  const valor = Number(valores.valor_servico || 0).toFixed(2);

  return `<?xml version="1.0" encoding="UTF-8"?><DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.02"><infDPS Id="${id}"><tpAmb>${dados.tpAmb}</tpAmb><dhEmi>${dhEmi}</dhEmi><verAplic>NotaDireta-1.0</verAplic><serie>${String(
    nota.serie || "1"
  )}</serie><nDPS>${Number(nota.numero || 1)}</nDPS><dCompet>${dCompet}</dCompet><tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>${ibge}</cLocEmi><prest><CNPJ>${cnpj}</CNPJ>${imPrest}<regTrib><opSimpNac>${optante}</opSimpNac><regEspTrib>${regimeEspecial}</regEspTrib></regTrib></prest><toma><${tomaTag}>${tomaDoc}</${tomaTag}><xNome>${esc(
    tomador.nome || tomador.name || tomador.razao_social || tomador.nome_completo || ""
  )}</xNome></toma><indDest>0</indDest><serv><locPrest><cLocPrestacao>${ibge}</cLocPrestacao></locPrest><cServ><cTribNac>${
    (servico.codigo_tributacao_nacional || servico.codigo_tributacao || servico.fiscal_code || "170601")
  }</cTribNac><xDescServ>${esc(servico.descricao || servico.fiscal_description || "Prestacao de servicos")}</xDescServ>${
    servico.codigo_nbs ? `<cNBS>${servico.codigo_nbs}</cNBS>` : ""
  }</cServ></serv><valores><vServPrest><vServ>${valor}</vServ></vServPrest><trib><tribMun><tribISSQN>${tribISSQN}</tribISSQN><tpRetISSQN>${retISSQN}</tpRetISSQN>${aliquota}</tribMun><totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores></infDPS></DPS>`;
}

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/* ------------------------------------------------------------------ */
/* assinatura XMLDSig (sem prefixo de namespace)                       */
/* ------------------------------------------------------------------ */
function canonizarInfDps(xml) {
  // o infDPS e o unico filho do DPS: recortar e canonicalizar de forma
  // deterministica (sem declaracao, sem espacos entre tags)
  const inicio = xml.indexOf("<infDPS");
  const fim = xml.indexOf("</infDPS>") + "</infDPS>".length;
  const trecho = xml.slice(inicio, fim);
  return `<infDPS xmlns="http://www.sped.fazenda.gov.br/nfse"${trecho.slice("<infDPS".length)}`;
}

function assinarDps(xml, cert) {
  const idMatch = xml.match(/<infDPS Id="([^"]+)"/);
  const id = idMatch[1];

  const inf = canonizarInfDps(xml);
  const digest = crypto.createHash("sha256").update(inf, "utf8").digest("base64");

  const signedInfo =
    `<SignedInfo xmlns="${DS}">` +
    `<CanonicalizationMethod Algorithm="${C14N}"></CanonicalizationMethod>` +
    `<SignatureMethod Algorithm="${RSA_SHA256}"></SignatureMethod>` +
    `<Reference URI="#${id}">` +
    `<Transforms><Transform Algorithm="${ENVELOPED}"></Transform>` +
    `<Transform Algorithm="${C14N}"></Transform></Transforms>` +
    `<DigestMethod Algorithm="${SHA256}"></DigestMethod>` +
    `<DigestValue>${digest}</DigestValue></Reference></SignedInfo>`;

  const assinatura = crypto
    .createSign("RSA-SHA256")
    .update(signedInfo, "utf8")
    .sign(cert.chavePem, "base64");

  const bloco =
    `<Signature xmlns="${DS}">${signedInfo}` +
    `<SignatureValue>${assinatura}</SignatureValue>` +
    `<KeyInfo><X509Data><X509Certificate>${cert.certDerB64}</X509Certificate></X509Data></KeyInfo></Signature>`;

  return xml.replace("</DPS>", bloco + "</DPS>");
}

/* ------------------------------------------------------------------ */
/* transporte mTLS                                                     */
/* ------------------------------------------------------------------ */
function chamar(ambiente, metodo, caminho, corpo, cert) {
  const base = new URL(AMBIENTES[ambiente] || AMBIENTES.restrita);
  const payload = corpo ? Buffer.from(JSON.stringify(corpo), "utf8") : null;

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: base.host,
        path: base.pathname + caminho,
        method: metodo,
        pfx: cert.pfx,
        passphrase: cert.senha,
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...(payload ? { "Content-Length": payload.length } : {}),
        },
        timeout: 60000,
      },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(data);
          } catch (_) {
            json = { raw: data.slice(0, 500) };
          }
          resolve({ status: res.statusCode, body: json });
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("timeout na Sefin")));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/* ------------------------------------------------------------------ */
/* rotas                                                               */
/* ------------------------------------------------------------------ */
app.get("/health", (_req, res) =>
  res.json({ ok: true, servico: "markes-fiscal-gateway", versao: "1.3.5", ambientes: Object.keys(AMBIENTES) })
);

app.post("/certificado/validar", (req, res) => {
  try {
    const { pfx_base64, senha } = req.body || {};
    const c = abrirCertificado(pfx_base64, senha);
    res.json({ ok: true, titular: c.titular, cnpj: c.cnpj, validade: c.validade });
  } catch (e) {
    res.status(400).json({ ok: false, erro: "Certificado invalido ou senha incorreta", detalhe: e.message });
  }
});

app.get("/certificado/atual", (_req, res) => {
  if (!PFX_ENV) return res.json({ ok: false, configurado: false });
  try {
    const c = abrirCertificado(PFX_ENV, SENHA_ENV);
    res.json({ ok: true, configurado: true, titular: c.titular, cnpj: c.cnpj, validade: c.validade });
  } catch (e) {
    res.status(500).json({ ok: false, configurado: true, erro: e.message });
  }
});

app.post("/debug/dps", (req, res) => {
  try {
    const body = req.body || {};
    const cert = certDoPedido(body.certificado);
    const xml = montarDps({ ...body, tpAmb: "2" });
    res.type("application/xml").send(assinarDps(xml, cert));
  } catch (e) {
    res.status(500).json({ erro: e.message });
  }
});

let ultimoNumeroOk = Number(process.env.NFSE_ULTIMO_NUMERO || 0);

app.post("/nfse/emitir", async (req, res) => {
  try {
    const body = req.body || {};
    const ambiente = Object.keys(AMBIENTES).includes(body.ambiente) ? body.ambiente : "restrita";
    const cert = certDoPedido(body.certificado);

    try {
      const resumo = { ambiente, empresa: body.empresa, nota: body.nota, tomador: body.tomador, servico: body.servico, valores: body.valores };
      console.log("EMITIR", JSON.stringify(resumo));
    } catch (e) {}

    const tpAmb = ambiente.startsWith("producao") ? "1" : "2";
    const pedido = Number((body.nota && body.nota.numero) || 1);
    let numero = Math.max(pedido, ultimoNumeroOk + 1);
    let ultima = null;

    for (let tentativa = 0; tentativa < 8; tentativa++) {
      const dados = { ...body, tpAmb, nota: { ...(body.nota || {}), numero } };
      const xml = montarDps(dados);

      // se o numero da DPS ja foi usado na Sefin, passa para o proximo
      try {
        const idDps = xml.match(/<infDPS Id="([^"]+)"/)[1].replace(/^DPS/, "");
        const chk = await chamar(ambiente, "GET", "/dps/" + idDps, null, cert);
        if (chk.status === 200) {
          console.log("numero " + numero + " ja existe na Sefin, tentando " + (numero + 1));
          numero += 1;
          continue;
        }
      } catch (e) {
        console.log("falha ao consultar DPS " + numero + ": " + e.message);
      }

      const assinado = assinarDps(xml, cert);
      const pacote = zlib.gzipSync(Buffer.from(assinado, "utf8")).toString("base64");
      const r = await chamar(ambiente, "POST", "/nfse", { dpsXmlGZipB64: pacote }, cert);
      ultima = r;

      if (r.status === 201 && r.body && r.body.nfseXmlGZipB64) {
        const notaXml = zlib.gunzipSync(Buffer.from(r.body.nfseXmlGZipB64, "base64")).toString("utf8");
        ultimoNumeroOk = numero;
        return res.json({
          ok: true,
          ambiente,
          numero,
          serie: (body.nota && body.nota.serie) || "1",
          chave_acesso: r.body.chaveAcesso,
          id_dps: r.body.idDps,
          processado_em: r.body.dataHoraProcessamento,
          xml_nota: notaXml,
        });
      }

      const texto = JSON.stringify(r.body || {});
      if (/E0014|já utilizad|ja utilizad|duplicidade/i.test(texto)) {
        console.log("numero " + numero + " ja usado, tentando " + (numero + 1));
        numero += 1;
        continue;
      }
      break;
    }

    res.status(ultima.status === 201 ? 400 : ultima.status).json({
      ok: false,
      ambiente,
      status: ultima.status,
      erros: (ultima.body && ultima.body.erros) || [],
      retorno: ultima.body,
    });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

async function consultarDps(req, res) {
  try {
    const fonte = { ...(req.query || {}), ...(req.body || {}) };
    const ambiente = Object.keys(AMBIENTES).includes(fonte.ambiente) ? fonte.ambiente : "producao";
    const cert = certDoPedido(fonte.certificado);
    const id = String(fonte.id_dps || fonte.idDps || fonte.id || (req.params && req.params.id) || "").replace(/^DPS/, "");
    const r = await chamar(ambiente, "GET", `/dps/${id}`, null, cert);
    if (r.status === 200 && r.body && r.body.chaveAcesso) {
      const nota = await chamar(ambiente, "GET", `/nfse/${r.body.chaveAcesso}`, null, cert);
      const xmlNota = nota.body && nota.body.nfseXmlGZipB64
        ? zlib.gunzipSync(Buffer.from(nota.body.nfseXmlGZipB64, "base64")).toString("utf8")
        : null;
      return res.json({ ok: true, existe: true, chave_acesso: r.body.chaveAcesso, processado_em: r.body.dataHoraProcessamento, xml_nota: xmlNota });
    }
    res.json({ ok: true, existe: false, retorno: r.body });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
}

app.get("/nfse/dps/:id", consultarDps);
app.post("/nfse/dps/consulta", consultarDps);

app.get("/nfse/:chave", async (req, res) => {
  try {
    const { ambiente = "restrita" } = req.query;
    const cert = certDoPedido(req.query);
    const r = await chamar(ambiente, "GET", `/nfse/${req.params.chave}`, null, cert);
    res.status(r.status).json(r.body);
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

function agoraComFuso() {
  const d = new Date(Date.now() - 3 * 3600 * 1000);
  return d.toISOString().slice(0, 19) + "-03:00";
}

/* evento de cancelamento no leiaute 1.02: Id = PRE + chave + 101101,
   dados do evento no grupo e101101, assinatura sobre o infPedReg */
function montarEventoCancelamento(chave, cert, motivo, codigoMotivo) {
  const id = "PRE" + chave + "101101";
  const inf =
    `<infPedReg Id="${id}">` +
    `<tpAmb>1</tpAmb>` +
    `<verAplic>MarkesFiscal_1.3.5</verAplic>` +
    `<dhEvento>${agoraComFuso()}</dhEvento>` +
    `<CNPJAutor>${cert.cnpj}</CNPJAutor>` +
    `<chNFSe>${chave}</chNFSe>` +
    `<e101101><xDesc>Cancelamento de NFS-e</xDesc>` +
    `<cMotivo>${codigoMotivo}</cMotivo>` +
    `<xMotivo>${esc(motivo)}</xMotivo></e101101>` +
    `</infPedReg>`;

  const infCanon = `<infPedReg xmlns="${NS_NFSE}"${inf.slice("<infPedReg".length)}`;
  const digest = crypto.createHash("sha256").update(infCanon, "utf8").digest("base64");
  const signedInfo =
    `<SignedInfo xmlns="${DS}">` +
    `<CanonicalizationMethod Algorithm="${C14N}"></CanonicalizationMethod>` +
    `<SignatureMethod Algorithm="${RSA_SHA256}"></SignatureMethod>` +
    `<Reference URI="#${id}">` +
    `<Transforms><Transform Algorithm="${ENVELOPED}"></Transform>` +
    `<Transform Algorithm="${C14N}"></Transform></Transforms>` +
    `<DigestMethod Algorithm="${SHA256}"></DigestMethod>` +
    `<DigestValue>${digest}</DigestValue></Reference></SignedInfo>`;
  const assinatura = crypto.createSign("RSA-SHA256").update(signedInfo, "utf8").sign(cert.chavePem, "base64");
  const bloco =
    `<Signature xmlns="${DS}">${signedInfo}` +
    `<SignatureValue>${assinatura}</SignatureValue>` +
    `<KeyInfo><X509Data><X509Certificate>${cert.certDerB64}</X509Certificate></X509Data></KeyInfo></Signature>`;

  return `<?xml version="1.0" encoding="UTF-8"?><pedRegEvento xmlns="${NS_NFSE}" versao="1.02">${inf}${bloco}</pedRegEvento>`;
}

app.post("/nfse/cancelar", async (req, res) => {
  try {
    const { ambiente = "producao", chave, motivo, codigo_motivo = "1" } = req.body || {};
    const cert = certDoPedido(req.body.certificado);
    const texto = String(motivo || "").trim();
    if (texto.length < 15) {
      return res.status(400).json({ ok: false, erro: "o motivo do cancelamento precisa ter pelo menos 15 caracteres" });
    }
    const xml = montarEventoCancelamento(chave, cert, texto, String(codigo_motivo));
    const pacote = zlib.gzipSync(Buffer.from(xml, "utf8")).toString("base64");
    const r = await chamar(ambiente, "POST", `/nfse/${chave}/eventos`, { pedidoRegistroEventoXmlGZipB64: pacote }, cert);
    const corpo = r.body || {};
    const aceito = r.status >= 200 && r.status < 300;
    let xmlEvento = null;
    if (aceito && corpo.eventoXmlGZipB64) {
      try { xmlEvento = zlib.gunzipSync(Buffer.from(corpo.eventoXmlGZipB64, "base64")).toString("utf8"); } catch (e) {}
    }
    res.status(r.status).json({ ok: aceito, chave, ambiente, evento: xmlEvento, retorno: corpo });
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

app.get("/parametros/:ibge", async (req, res) => {
  try {
    const { ambiente = "restrita" } = req.query;
    const cert = certDoPedido(req.query);
    const r = await chamar(ambiente, "GET", `/ParametrosMunicipais?codigoMunicipio=${req.params.ibge}`, null, cert);
    res.status(r.status).json(r.body);
  } catch (e) {
    res.status(500).json({ ok: false, erro: e.message });
  }
});

const PORT = process.env.PORT || 8090;
app.listen(PORT, () => console.log(`markes-fiscal-gateway ouvindo na porta ${PORT}`));
