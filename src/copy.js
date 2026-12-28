export const DISCLAIMER =
  "O nome Proteção Intelectual é o nome da empresa e do serviço. Ele não significa, por si só, que um direito esteja reconhecido, nem substitui registro em órgão público.";

export function termsText(config) {
  if (config.isDemo) {
    return "Ao criar a conta, você aceita os termos desta demonstração: os dados são fictícios, as integrações de carimbo, assinatura e envio estão simuladas, e nenhum envio real é feito.";
  }
  return "Ao criar a conta, você aceita os termos de uso deste ambiente privado. Enquanto não houver credencial real, as integrações de carimbo, assinatura e envio permanecem simuladas, e nenhum envio real é feito.";
}

export function fileKeepNote() {
  return "Ao registrar, você escolhe: guardar o arquivo original no cofre, além do hash, ou registrar só o hash. O cofre gera o SHA-256 de cada novo item e registra quem acessa a obra.";
}

export function signatureNote(simulated = true) {
  if (simulated) {
    return "Assinatura simulada. A integração real com as plataformas de assinatura ainda não está ligada. A forma da assinatura no serviço real ainda não está confirmada.";
  }
  return "A forma da assinatura ainda não está confirmada nesta versão.";
}

export function timestampNote(simulated = true) {
  if (simulated) {
    return "Carimbo ICP-Brasil, simulado nesta versão, com token e cadeia conferíveis.";
  }
  return "Carimbo ICP-Brasil, com token e cadeia conferíveis.";
}

export function uploadNote() {
  return "Os arquivos passam por verificação de tipo, tamanho e conteúdo, e arquivos perigosos são recusados. A varredura com antivírus real ainda não entra nesta versão.";
}

export const PLANS_NOTE =
  "Planos e pagamento aguardam decisão do Thiago. Enquanto isso, esta área usa nomes, preços, meio de pagamento e nota fiscal fictícios, marcados como fictícios. Nada é cobrado e nenhum provedor de pagamento é chamado.";

export const RECOVERY_NOTE =
  "O pedido de recuperação fica registrado. A recuperação ainda não redefine a senha, porque o envio de e-mail não está ligado.";

export const CATEGORIES = [
  "Texto",
  "Imagem",
  "Áudio",
  "Vídeo",
  "Marca",
  "Software",
  "Música",
  "Moda",
  "Design",
  "Outro",
];

export const FORBIDDEN_UI = [
  "validade jurídica",
  "validade juridica",
  "laudo",
  "inviolável",
  "inviolavel",
  "autoria",
  "titularidade",
  "primeiro registro",
  "garante",
  "stj validou",
  "dossiê",
  "dossie",
  "cartório",
  "cartorio",
  "fé pública",
  "fe publica",
  "blindada",
  "bry",
];

// Decisões do Thiago de 28/12/2026 à tarde (especificação v3, seções 1.4 a 1.12).

// 1.10: textos oficiais de entrega por canal. A situação diz só "entregue".
export const DELIVERY_TEXT = {
  email: "Entregue ao servidor do destinatário",
  sms: "Entregue à operadora do destinatário",
  whatsapp: "Entregue no WhatsApp do destinatário",
};

export const CHANNEL_LABEL = {
  email: "E-mail",
  sms: "SMS",
  whatsapp: "WhatsApp",
};

// 1.9: identificação da AR Online. A logo vem do arquivo local /workspace/pagina_notificado/logo.svg,
// usado na página pública da comunicação da AR Online, copiado para public/ar-online-logo.svg.
export const AR_ONLINE_LOGO = "/ar-online-logo.svg";

export const AR_ONLINE_ID_NOTE =
  "Envio e entrega pela AR Online, simulados nesta versão.";

export const PROOF_LINK_NOTE =
  "Link interno simulado da prova de envio e entrega. O formato real do link da prova da AR Online continua em aberto.";

// Formato fictício, só para mostrar onde o link real entraria. Não é o formato da AR Online.
export const PROOF_FORMAT_FICTITIOUS_PREFIX = "https://prova-ficticia.exemplo.invalid/envio/";

export const PROOF_FORMAT_NOTE =
  "Formato fictício do endereço da prova, a resolver depois. Não é o formato real da AR Online. O link que abre a prova é o link interno simulado acima.";

// Na própria página da prova não há link acima: esta página já é o link interno simulado.
export const PROOF_FORMAT_NOTE_NA_PROVA =
  "Formato fictício do endereço da prova, a resolver depois. Não é o formato real da AR Online. Esta página é o link interno simulado da prova.";

// 1.11: declaração do responsável.
export const DECLARATION_QUALITIES = [
  ["autor", "Autor"],
  ["cotitular", "Cotitular"],
  ["cessionario", "Cessionário"],
  ["representante", "Representante"],
];

export const COAUTHOR_INVITE_NOTE =
  "Convite simulado: nada é enviado ao coautor. O link de cada coautor aparece aqui para abrir a tela local em que ele confirma ou recusa, só para demonstração.";

export const DECLARATION_NOTE =
  "É uma declaração de quem registra. A plataforma não verifica o que foi declarado.";

// 1.4: central de ajuda. Triagem por tipo.
export const SUPPORT_KINDS = [
  ["uso", "Dúvida de uso"],
  ["tecnico", "Problema técnico"],
  ["cobranca", "Cobrança e plano"],
  ["juridico", "Conteúdo jurídico"],
];

export const SUPPORT_LEGAL_NOTE =
  "Pedido com conteúdo jurídico não é respondido como parecer.";

export const SUPPORT_SEPARATE_NOTE =
  "O atendimento do André fica à parte desta central de ajuda.";

export const SUPPORT_OPEN_NOTE =
  "O canal de abertura do chamado, o prazo de resposta e a ferramenta de atendimento ainda não estão definidos. Nesta versão o chamado fica registrado nesta central, sem envio.";

// Valores fictícios pedidos pelo Thiago em 28/12/2026 às 15h14, para completar a tela. Não são decisão.
export const SUPPORT_FICTITIOUS = {
  channel: "formulário desta central de ajuda",
  deadline: "até 2 dias úteis",
  tool: "registro local da própria central (sem ferramenta externa)",
};

export const SUPPORT_FICTITIOUS_NOTE =
  "Canal, prazo de resposta e ferramenta abaixo são fictícios, a resolver depois. Não são decisão do Thiago.";

export const FICTITIOUS_TAG = "fictício, a resolver depois";

// 1.5: estrutura de planos. Nomes e preços não foram definidos.
// Nomes, preços e limites fictícios, a resolver depois. As chaves continuam opcao-1 e opcao-2.
export const PLAN_OPTIONS = [
  ["opcao-1", "Plano Essencial (fictício)", "R$ 49,00 por mês (fictício)", "até 10 obras e 20 notificações por mês (limites fictícios)"],
  ["opcao-2", "Plano Profissional (fictício)", "R$ 149,00 por mês (fictício)", "até 100 obras e 200 notificações por mês (limites fictícios)"],
];

export const PLAN_PRICES = {
  "opcao-1": "R$ 49,00 (fictício)",
  "opcao-2": "R$ 149,00 (fictício)",
};

export const PAYMENT_METHODS = [
  ["cartao", "Cartão de crédito (fictício, simulado)"],
  ["pix", "Pix (fictício, simulado)"],
  ["boleto", "Boleto (fictício, simulado)"],
];

export const PAYMENT_NOTE =
  "Meio de pagamento fictício e simulado. Nenhum dado de cartão, chave Pix ou boleto é pedido, nenhum provedor de pagamento é chamado e nada é cobrado.";

export const INVOICE_NOTE =
  "Faturas e notas fiscais fictícias, geradas só como registro local. Nenhuma nota fiscal real é emitida.";

export const PLAN_STRUCTURE_NOTE =
  "Estrutura de autosserviço: contratar, trocar e cancelar um plano, e ver conta, plano, uso e faturas. Os nomes, os preços e os limites dos planos abaixo são fictícios, a resolver depois.";

export const PLAN_BILLING_NOTE =
  "Preço, meio de pagamento e nota fiscal aguardam decisão do Thiago. Até lá, aparecem aqui só como valores fictícios, marcados como fictícios, sem cobrança e sem emissão real.";
